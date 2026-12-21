//! Disposable Windows VM only. Exercises the production SCM loop with all
//! base filters constrained to a single test copy of curl, never the whole VM.
#![forbid(unsafe_code)]
#[path = "../src/host.rs"]
#[allow(dead_code)]
mod host;
use rivet_ipc::{
    PIPE_NAME, PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope,
};
use rivet_wfp::{CompiledFilter, FilterKey, FilterSource, WfpBackend};
use rivet_windows::{pipe::PipeStream, scm, wfp_live::LiveWfpBackend};
const EXE: &str = r"C:\RivetQA\probe.exe";
struct Scoped(LiveWfpBackend);
fn scoped(f: &CompiledFilter) -> Result<CompiledFilter, String> {
    if f.source != FilterSource::DefaultBlock || f.action != rivet_policy::Action::Block {
        return Err("Unexpected test filter".into());
    }
    let mut scoped = f.clone();
    scoped.app = Some(EXE.into());
    Ok(scoped)
}
impl WfpBackend for Scoped {
    fn begin(&mut self) -> Result<(), String> {
        self.0.begin()
    }
    fn list_filters(&self) -> Result<Vec<CompiledFilter>, String> {
        self.0.list_filters()
    }
    fn commit(&mut self) -> Result<(), String> {
        self.0.commit()
    }
    fn abort(&mut self) {
        self.0.abort()
    }
    fn delete_filter(&mut self, _: FilterKey) -> Result<(), String> {
        Err("No deletes during probe".into())
    }
    fn add_filter(&mut self, f: &CompiledFilter) -> Result<(), String> {
        self.0.add_filter(&scoped(f)?)
    }
}
fn entry(rt: &scm::Runtime) -> Result<(), String> {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let result = host::run_backend(rt, dir, Scoped(LiveWfpBackend::open()?));
    if result.is_ok() {
        LiveWfpBackend::open()?.clean_all()?;
    }
    if let Err(e) = &result {
        let _ = std::fs::write(dir.join("last-error.txt"), e);
    }
    result
}
fn profile() -> rivet_core::Model {
    rivet_core::Model::new(rivet_import::parse(format!(r#"<root type="3" version="6"><apps><item path="{EXE}" /></apps><rules_custom/></root>"#).as_bytes()).unwrap())
}
fn main() -> Result<(), String> {
    let arg = std::env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "mode" => {
            println!("{:?}", LiveWfpBackend::active_mode()?);
            return Ok(());
        }
        "--service" => return scm::dispatch(entry),
        "install-probe" => {
            if scm::state()? != scm::State::Missing
                || LiveWfpBackend::active_mode()?.is_some()
                || !std::path::Path::new(EXE).is_file()
            {
                return Err("Expected clean test VM".into());
            }
            let model = profile();
            let plan = rivet_wfp::compile(&model.policy);
            assert_eq!(plan.filters.len(), 4);
            for f in &plan.filters {
                assert_eq!(scoped(f)?.app.as_deref(), Some(EXE));
            }
            return scm::install_service(&std::env::current_exe().unwrap(), &model.backup()?);
        }
        _ => {}
    }
    let pid = scm::running_pid()?;
    let request = match arg.as_str() {
        "status" => Request::GetStatus,
        "events" => Request::GetActivity {
            after: 0,
            include_events: true,
        },
        "grant" | "cancel" => Request::TemporaryAccess {
            app: EXE.into(),
            expected_revision: Some(1),
            minutes: (arg == "grant").then_some(5),
        },
        "publish" => Request::PublishProfile {
            expected_revision: Some(1),
            document: String::from_utf8(profile().backup()?).unwrap(),
        },
        _ => return Err("unknown probe command".into()),
    };
    let mut pipe = PipeStream::connect_service(PIPE_NAME, pid)?;
    rivet_ipc::write_frame(
        &mut pipe,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 1,
            request,
        },
    )?;
    let reply: ResponseEnvelope = rivet_ipc::read_frame(&mut pipe).map_err(|e| format!("{e:?}"))?;
    match reply.result.map_err(|e| format!("{e:?}"))? {
        Response::Activity {
            revision,
            events,
            timers,
            subscribed,
            dropped,
            ..
        } => {
            let own: Vec<_> = events
                .iter()
                .filter(|e| {
                    e.app
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(EXE))
                })
                .collect();
            println!(
                "rev={revision:?} timers={} subscribed={subscribed} dropped={dropped} probe_events={} source={:?}",
                timers.len(),
                own.len(),
                own.last().and_then(|e| e.source_label.as_ref())
            );
        }
        other => println!("{other:?}"),
    }
    Ok(())
}
#[test]
fn all_probe_filters_are_program_specific() {
    let plan = rivet_wfp::compile(&profile().policy);
    assert_eq!(plan.filters.len(), 4);
    for f in &plan.filters {
        assert_eq!(scoped(f).unwrap().app.as_deref(), Some(EXE));
    }
}
