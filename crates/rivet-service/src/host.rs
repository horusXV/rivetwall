//! Dedicated SCM process. All WFP and SQLite work stays on the service thread.
use rivet_core::Model;
use rivet_ipc::{AuthContext, ClientRole, MAX_FRAME_BYTES};
use rivet_service::{ServiceCore, serve_one};
use rivet_storage::Store;
use rivet_wfp::WfpBackend;
use rivet_windows::{pipe::ServicePipe, scm::Runtime, wfp_live::LiveWfpBackend};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|e| e.to_string())
}

fn restore(dir: &std::path::Path) -> Result<(Model, Store), String> {
    let bytes = std::fs::read(dir.join("profile.json")).map_err(|e| e.to_string())?;
    let mut model = Model::from_backup(&bytes)?;
    let store = Store::open(&dir.join("policy.db"), &bytes)?;
    model.load_head(&store)?;
    if model.head.is_none() {
        model.save(&store)?;
    }
    model.purge_expired_timers(now()?);
    Ok((model, store))
}

#[derive(Default)]
struct Exchange {
    request: Vec<u8>,
    reply: Vec<u8>,
    sent: usize,
    since: Option<Instant>,
}

fn frame_ready(bytes: &[u8]) -> Result<bool, String> {
    if bytes.len() < 4 {
        return Ok(false);
    }
    let n = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&n) || bytes.len() > n + 4 {
        return Err("Некорректный кадр IPC".into());
    }
    Ok(bytes.len() == n + 4)
}

impl Exchange {
    fn step<B: WfpBackend>(
        &mut self,
        pipe: &ServicePipe,
        core: &mut ServiceCore<B>,
    ) -> Result<(), String> {
        if self.since.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(5) {
            return Err("Истекло время запроса IPC".into());
        }
        let mut buf = [0; 16384];
        let count = pipe.receive(&mut buf).map_err(|e| e.to_string())?;
        if self.reply.is_empty() {
            self.request.extend_from_slice(&buf[..count]);
            if !frame_ready(&self.request)? {
                return Ok(());
            }
            let peer = pipe.identity()?;
            let auth = AuthContext {
                sid: peer.sid,
                session_id: peer.session_id,
                role: if peer.admin {
                    ClientRole::Admin
                } else {
                    ClientRole::Viewer
                },
            };
            serve_one(&mut self.request.as_slice(), &mut self.reply, &auth, core)?;
        } else if count > 0 {
            return Err("Один запрос на соединение".into());
        }
        // Keep the connection alive until the peer consumes the response and closes.
        if self.sent < self.reply.len() {
            self.sent += pipe
                .send(&self.reply[self.sent..])
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn service_log_path() -> std::path::PathBuf {
    let root = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    root.join("Rivetwall").join("service.log")
}

fn log_service(level: &str, msg: &str) {
    use std::io::Write;
    let path = service_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let ts = now().unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "[{ts}] [{level}] {msg}");
    }
}

pub fn run(runtime: &Runtime) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("Нет каталога службы")?;
    log_service(
        "INFO",
        &format!("Запуск rivet-service из {}", dir.display()),
    );
    let result = run_in(runtime, dir);
    match &result {
        Ok(()) => log_service("INFO", "Штатная остановка rivet-service"),
        Err(e) => {
            log_service("ERROR", e);
            let _ = std::fs::write(dir.join("last-error.txt"), e);
        }
    }
    result
}

fn run_in(runtime: &Runtime, dir: &std::path::Path) -> Result<(), String> {
    run_backend(runtime, dir, LiveWfpBackend::open()?)
}
pub fn run_backend(
    runtime: &Runtime,
    dir: &std::path::Path,
    backend: impl WfpBackend,
) -> Result<(), String> {
    let (model, store) = restore(dir)?;
    log_service(
        "INFO",
        &format!(
            "Профиль загружен (ревизия {:?}, приложений {}, правил {})",
            model.head,
            model.doc.apps.len(),
            model.doc.rules.len()
        ),
    );
    let mut pipe = ServicePipe::bind(rivet_ipc::PIPE_NAME)?;
    let mut core = ServiceCore::new(model, Some(store), backend, false, true);
    let subscription = rivet_windows::wfp_events::NetEventSubscription::start(1024).ok();
    core.activity.subscribed = subscription.is_some();
    let report = core.sync_backend().map_err(|e| e.to_string())?;
    log_service(
        "INFO",
        &format!(
            "WFP синхронизирован (+{} / -{}, без изменений {}), подписка={}",
            report.added, report.removed, report.unchanged, core.activity.subscribed
        ),
    );
    let result = (|| -> Result<(), String> {
        runtime.ready()?;
        let mut exchange = Exchange::default();
        let mut next = Instant::now();
        let mut next_wildcard = Instant::now() + Duration::from_secs(30);
        while !runtime.stopping() {
            if Instant::now() >= next {
                core.activity.tick(Instant::now());
                if let Some(sub) = &subscription {
                    let mut events = sub.drain();
                    core.activity.dropped = sub.dropped_total();
                    if !events.is_empty() {
                        rivet_windows::wfp_events::enrich(&mut events);
                        core.activity.record(events);
                    }
                }
                core.expire(now()?)
                    .map_err(|e| format!("Ошибка таймера: {e:?}"))?;
                if Instant::now() >= next_wildcard {
                    if core.model.policy.has_wildcards() {
                        let _ = core.sync_backend();
                    }
                    next_wildcard = Instant::now() + Duration::from_secs(30);
                }
                next = Instant::now() + Duration::from_secs(1);
            }
            let connected = pipe.connected()?;
            if connected && exchange.step(&pipe, &mut core).is_err() {
                pipe.reset();
                exchange = Exchange::default();
            }
            std::thread::sleep(Duration::from_millis(if connected { 10 } else { 100 }));
        }
        runtime.stop_pending()?;
        Ok(())
    })();
    core.prepare_stop()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_frames_are_bounded_and_never_dispatched_early() {
        assert!(!frame_ready(&[2, 0, 0]).unwrap());
        assert!(!frame_ready(&[2, 0, 0, 0, 1]).unwrap());
        assert!(frame_ready(&[2, 0, 0, 0, 1, 2]).unwrap());
        assert!(frame_ready(&[2, 0, 0, 0, 1, 2, 3]).is_err());
        assert!(frame_ready(&[0; 4]).is_err());
        assert!(frame_ready(&u32::MAX.to_le_bytes()).is_err());
    }
    #[test]
    fn restart_restores_committed_policy_and_rejects_bad_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "rivet-scm-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let base =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let path = dir.join("profile.json");
        std::fs::write(&path, base.backup().unwrap()).unwrap();
        let (mut model, store) = restore(&dir).unwrap();
        assert!(model.head.is_some());
        model.doc.flags[0] = !model.doc.flags[0];
        model.rebuild();
        let id = model.save(&store).unwrap();
        drop(store);
        let (loaded, store) = restore(&dir).unwrap();
        assert_eq!(loaded.head, Some(id));
        assert_eq!(loaded.doc, model.doc);
        drop(store);
        std::fs::write(&path, b"invalid").unwrap();
        assert!(restore(&dir).is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(dir.join("policy.db")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
