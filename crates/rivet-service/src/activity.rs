use rivet_events::RawNetEvent;
use rivet_ipc::{IpcError, Response};
use rivet_windows::{RunningApp, wfp_live::LiveWfpBackend};
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

const HISTORY: usize = 512;
struct Grant {
    _permit: Option<LiveWfpBackend>,
    deadline: Option<Instant>,
    processes: Option<RunningApp>,
}
#[derive(Default)]
pub struct Activity {
    grants: BTreeMap<String, Grant>,
    log: VecDeque<RawNetEvent>,
    cursor: u64,
    pub dropped: u64,
    rejected: u64,
    pub subscribed: bool,
}
impl Activity {
    pub fn record(&mut self, events: Vec<RawNetEvent>) {
        for event in events {
            if event.app.as_ref().is_some_and(|s| s.len() > 4096)
                || event.source_label.as_ref().is_some_and(|s| s.len() > 4096)
            {
                self.rejected += 1;
                continue;
            }
            if self.log.len() == HISTORY {
                self.log.pop_front();
            }
            self.log.push_back(event);
            self.cursor += 1;
        }
    }
    pub fn tick(&mut self, now: Instant) {
        self.grants.retain(|_, g| {
            g.deadline.is_none_or(|d| now < d)
                && g.processes.as_ref().is_none_or(RunningApp::running)
        });
    }
    pub fn cancel_all(&mut self) {
        self.grants.clear();
    }
    pub(super) fn change(
        &mut self,
        model: &rivet_core::Model,
        path: &str,
        minutes: Option<u64>,
        simulation: bool,
    ) -> Result<(), IpcError> {
        let invalid = |s: &str| IpcError::InvalidRequest(s.into());
        let current = self
            .grants
            .keys()
            .find(|k| k.eq_ignore_ascii_case(path))
            .cloned();
        let Some(minutes) = minutes else {
            let key = current.ok_or_else(|| invalid("Таймер уже завершён"))?;
            self.grants.remove(&key);
            return Ok(());
        };
        if !matches!(minutes, 0 | 5 | 15 | 30) || current.is_some() || self.grants.len() >= 32 {
            return Err(invalid(
                "Недопустимый срок, повтор или превышен лимит таймеров",
            ));
        }
        let path = model
            .doc
            .apps
            .iter()
            .find(|s| s.eq_ignore_ascii_case(path))
            .ok_or_else(|| invalid("Сначала передайте профиль с этим EXE в службу"))?;
        if path.len() > 1024
            || !path.as_bytes().get(1..3).is_some_and(|s| s == b":\\")
            || path.contains(['*', '?', '\0'])
            || !path.to_ascii_lowercase().ends_with(".exe")
            || model
                .policy
                .allowed_apps
                .iter()
                .any(|a| a.eq_ignore_ascii_case(path))
        {
            return Err(invalid("Нужен локальный EXE без общего разрешения"));
        }
        let processes = if minutes == 0 {
            Some(RunningApp::capture(path).map_err(IpcError::InvalidRequest)?)
        } else {
            None
        };
        let permit = if simulation {
            None
        } else {
            Some(LiveWfpBackend::temporary(path).map_err(IpcError::BackendError)?)
        };
        self.grants.insert(
            path.clone(),
            Grant {
                _permit: permit,
                deadline: (minutes != 0)
                    .then(|| Instant::now() + Duration::from_secs(minutes * 60)),
                processes,
            },
        );
        Ok(())
    }
    pub(super) fn snapshot(&self, revision: Option<i64>, after: u64, include: bool) -> Response {
        let oldest = self.cursor - self.log.len() as u64;
        let start = after.clamp(oldest, self.cursor);
        let mut budget = 96 * 1024usize;
        let events: Vec<_> = if include {
            self.log
                .iter()
                .skip((start - oldest) as usize)
                .take(128)
                .take_while(|ev| {
                    let bytes = 256
                        + ev.app.as_ref().map_or(0, String::len)
                        + ev.source_label.as_ref().map_or(0, String::len);
                    if bytes > budget {
                        return false;
                    }
                    budget -= bytes;
                    true
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let timers = self
            .grants
            .iter()
            .map(|(path, g)| {
                (
                    path.clone(),
                    g.deadline.map(|d| {
                        d.saturating_duration_since(Instant::now())
                            .as_secs()
                            .div_ceil(60)
                    }),
                )
            })
            .collect();
        Response::Activity {
            revision,
            timers,
            cursor: if include {
                start + events.len() as u64
            } else {
                self.cursor
            },
            missed: if include {
                oldest.saturating_sub(after)
            } else {
                0
            },
            events,
            dropped: self.dropped + self.rejected,
            subscribed: self.subscribed,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn event(timestamp_ms: u64) -> RawNetEvent {
        RawNetEvent {
            timestamp_ms,
            app: Some(r"C:\Demo\Client.exe".into()),
            direction: rivet_policy::Direction::Out,
            protocol: 6,
            local_port: 0,
            local_addr: None,
            remote: "192.0.2.1:443".parse().unwrap(),
            action: rivet_policy::Action::Block,
            filter_id: 44,
            layer_id: 0,
            source_label: None,
        }
    }
    #[test]
    fn history_has_independent_cursors_and_accounts_for_overflow() {
        let mut a = Activity::default();
        a.record((1..=600).map(event).collect());
        for _ in 0..2 {
            let Response::Activity {
                events,
                cursor,
                missed,
                ..
            } = a.snapshot(Some(1), 0, true)
            else {
                panic!()
            };
            assert_eq!(missed, 88);
            assert_eq!(events[0].timestamp_ms, 89);
            assert_eq!(cursor, 216);
            let Response::Activity { events, missed, .. } = a.snapshot(Some(1), cursor, true)
            else {
                panic!()
            };
            assert_eq!(missed, 0);
            assert_eq!(events[0].timestamp_ms, 217);
        }
        assert!(
            matches!(a.snapshot(None,1,false),Response::Activity{events,cursor:600,..} if events.is_empty())
        );
    }
    #[test]
    fn large_unicode_events_fit_ipc_frame() {
        let mut a = Activity::default();
        let mut e = event(1);
        e.source_label = Some("\u{1}".repeat(4096));
        e.app = Some("Я".repeat(2048));
        a.record(vec![e; 512]);
        let result = a.snapshot(None, 0, true);
        assert!(matches!(&result,Response::Activity{cursor,..} if *cursor>0&&*cursor<128));
        let reply = rivet_ipc::ResponseEnvelope {
            request_id: 1,
            version: rivet_ipc::PROTOCOL_VERSION,
            result: Ok(result),
        };
        rivet_ipc::write_frame(&mut Vec::new(), &reply).unwrap();
    }
}
