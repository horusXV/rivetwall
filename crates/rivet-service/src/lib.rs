//! Privileged service core: serialized policy mutations, RBAC, atomic WFP transactions, and IPC dispatch.
#![forbid(unsafe_code)]

mod activity;
use rivet_core::Model;
use rivet_events::{AggregatedEvent, EventAggregator, RawNetEvent};
use rivet_ipc::{
    AuthContext, IpcError, PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope,
    authorize, check_revision, read_request, write_frame,
};
use rivet_policy::Flow;
use rivet_storage::Store;
use rivet_wfp::{FilterPlan, WfpBackend, apply_plan, compile};
use std::io::{Read, Write};

pub struct ServiceCore<B: WfpBackend> {
    pub model: Model,
    pub store: Option<Store>,
    pub backend: B,
    pub events: EventAggregator,
    pub simulation_only: bool,
    pub wfp_available: bool,
    cleared: bool,
    pub activity: activity::Activity,
}

impl<B: WfpBackend> ServiceCore<B> {
    pub fn new(
        model: Model,
        store: Option<Store>,
        backend: B,
        simulation_only: bool,
        wfp_available: bool,
    ) -> Self {
        Self {
            model,
            store,
            backend,
            events: EventAggregator::new(3_000),
            simulation_only,
            wfp_available,
            cleared: false,
            activity: Default::default(),
        }
    }

    pub fn ingest_event(&mut self, ev: RawNetEvent) -> Option<AggregatedEvent> {
        self.events.ingest(ev)
    }

    fn compile_current(&self) -> FilterPlan {
        if !self.simulation_only {
            let (mut resolved, _skipped) = self.model.policy.prepare_for_live(
                |pattern| {
                    rivet_windows::watcher::resolve_wildcard_paths(pattern)
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect()
                },
                |path| std::path::Path::new(path).is_file(),
            );
            // Drop uninstalled bare service names so WFP compilation never aborts on stale services.
            let is_valid_entry = |entry: &str| {
                if entry.eq_ignore_ascii_case("System")
                    || entry.to_ascii_uppercase().starts_with("S-1-15-2-")
                    || entry.contains(['\\', '/', ':'])
                {
                    true
                } else {
                    rivet_windows::sid::service_sid_string(entry).is_ok()
                }
            };
            resolved.app_zones.retain(|a, _| is_valid_entry(a));
            resolved.allowed_apps.retain(|a| is_valid_entry(a));
            resolved
                .allowed_services
                .retain(|s| rivet_windows::sid::service_sid_string(s).is_ok());
            resolved.rules.retain_mut(|r| {
                if r.apps.is_empty() {
                    return true;
                }
                r.apps.retain(|a| is_valid_entry(a));
                !r.apps.is_empty()
            });
            compile(&resolved)
        } else {
            compile(&self.model.policy)
        }
    }

    /// Synchronizes the backend with the current in-memory policy at service startup.
    pub fn sync_backend(&mut self) -> Result<rivet_wfp::ApplyReport, rivet_wfp::TxError> {
        let plan = self.compile_current();
        let report = apply_plan(&mut self.backend, &plan)?;
        self.cleared = false;
        Ok(report)
    }

    /// Keep base rules and temporary blocks. No temporary allow may outlive its timer owner.
    pub fn prepare_stop(&mut self) -> Result<(), String> {
        self.activity.cancel_all();
        if self.cleared {
            return Ok(());
        }
        let mut policy = self.model.policy.clone();
        let before = policy.rules.len();
        policy
            .rules
            .retain(|rule| rule.expires_at.is_none() || rule.action != rivet_policy::Action::Allow);
        if policy.rules.len() != before {
            apply_plan(&mut self.backend, &compile(&policy)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn expire(&mut self, now: u64) -> Result<usize, IpcError> {
        if self.cleared {
            return Ok(0);
        }
        let count = self.model.purge_expired_timers(now);
        if count > 0 {
            self.persist_policy()?;
        }
        Ok(count)
    }

    pub fn handle(&mut self, auth: &AuthContext, req: Request) -> Result<Response, IpcError> {
        authorize(auth, &req)?;

        match req {
            Request::GetActivity {
                after,
                include_events,
            } => Ok(self
                .activity
                .snapshot(self.model.head, after, include_events)),
            Request::TemporaryAccess {
                expected_revision,
                app,
                minutes,
            } => {
                check_revision(expected_revision, self.model.head)?;
                if self.cleared {
                    return Err(IpcError::InvalidRequest("Фильтры отключены".into()));
                }
                self.activity
                    .change(&self.model, &app, minutes, self.simulation_only)?;
                Ok(self.activity.snapshot(self.model.head, 0, false))
            }
            Request::GetStatus => {
                let active_filters = self
                    .backend
                    .list_filters()
                    .map_err(IpcError::BackendError)?
                    .len();
                Ok(Response::Status {
                    service_version: env!("CARGO_PKG_VERSION").into(),
                    active_revision: self.model.head,
                    simulation_only: self.simulation_only,
                    wfp_available: self.wfp_available,
                    active_filters,
                })
            }
            Request::GetProfile => {
                let bytes = self.model.backup().map_err(IpcError::BackendError)?;
                let document =
                    String::from_utf8(bytes).map_err(|e| IpcError::BackendError(e.to_string()))?;
                Ok(Response::Profile {
                    revision: self.model.head,
                    document,
                })
            }
            Request::GetCompiledPlan => {
                let plan = compile(&self.model.policy);
                Ok(Response::CompiledPlan {
                    stats: plan.stats,
                    provider_guid: plan.provider_guid,
                    sublayer_guid: plan.sublayer_guid,
                })
            }
            Request::ExplainFlow {
                app,
                remote,
                protocol,
                direction,
            } => {
                let d = self.model.policy.explain(&Flow {
                    app: &app,
                    remote,
                    protocol,
                    direction,
                });
                Ok(Response::Explanation {
                    action: d.action,
                    reason: d.reason.to_owned(),
                    matches: d.matches.into_iter().map(str::to_owned).collect(),
                })
            }
            Request::PublishProfile {
                expected_revision,
                document,
            } => {
                check_revision(expected_revision, self.model.head)?;
                let candidate =
                    Model::from_backup(document.as_bytes()).map_err(IpcError::InvalidRequest)?;
                self.model.doc = candidate.doc;
                self.model.rebuild();
                self.commit_mutation()
            }
            Request::SetAppAllowed {
                expected_revision,
                app,
                allowed,
            } => {
                check_revision(expected_revision, self.model.head)?;
                let idx = self.model.add_app(&app).map_err(IpcError::InvalidRequest)?;
                self.model.set_app_access(idx, allowed);
                self.model.rebuild();
                self.commit_mutation()
            }
            Request::UpsertRule {
                expected_revision,
                index,
                rule,
            } => {
                check_revision(expected_revision, self.model.head)?;
                let res = if index.is_none() && rule.apps.len() == 1 {
                    self.model.add_scoped_rule(rule).map(|_| ())
                } else {
                    self.model.put_rule(index, rule).map(|_| ())
                };
                if let Err(e) = res {
                    self.model.undo();
                    return Err(IpcError::InvalidRequest(e));
                }
                self.commit_mutation()
            }
            Request::DeleteRule {
                expected_revision,
                index,
            } => {
                check_revision(expected_revision, self.model.head)?;
                if let Err(e) = self.model.remove_rule(index) {
                    self.model.undo();
                    return Err(IpcError::InvalidRequest(e));
                }
                self.commit_mutation()
            }
            Request::Rollback {
                expected_revision,
                target_revision,
            } => {
                check_revision(expected_revision, self.model.head)?;
                if let Err(e) = self.model.restore(self.store.as_ref(), target_revision) {
                    self.model.undo();
                    return Err(IpcError::InvalidRequest(e));
                }
                self.commit_mutation()
            }
            Request::CleanWfp => {
                let empty = FilterPlan {
                    provider_guid: rivet_wfp::PROVIDER_GUID.into(),
                    sublayer_guid: rivet_wfp::SUBLAYER_GUID.into(),
                    sublayer_weight: rivet_wfp::SUBLAYER_WEIGHT,
                    filters: Vec::new(),
                    stats: Default::default(),
                };
                let report = apply_plan(&mut self.backend, &empty)
                    .map_err(|e| IpcError::BackendError(e.to_string()))?;
                self.activity.cancel_all();
                self.cleared = true;
                Ok(Response::WfpCleaned {
                    removed_filters: report.removed,
                })
            }
        }
    }

    fn commit_mutation(&mut self) -> Result<Response, IpcError> {
        let result = self.persist_policy()?;
        self.activity.cancel_all();
        Ok(result)
    }
    fn persist_policy(&mut self) -> Result<Response, IpcError> {
        if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            self.model.purge_expired_timers(now.as_secs());
        }
        let plan = self.compile_current();
        let report = match apply_plan(&mut self.backend, &plan) {
            Ok(report) => report,
            Err(e) => {
                self.model.undo();
                return Err(IpcError::BackendError(e.to_string()));
            }
        };

        let revision = if let Some(store) = &self.store {
            match self.model.save(store) {
                Ok(id) => id,
                Err(e) => {
                    // Roll back in-memory model and restore previous WFP plan so SQLite and WFP stay aligned.
                    self.model.undo();
                    if let Ok(now) =
                        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    {
                        self.model.purge_expired_timers(now.as_secs());
                    }
                    let mut rollback = compile(&self.model.policy);
                    if self.cleared {
                        rollback.filters.clear();
                    }
                    if let Err(restore) = apply_plan(&mut self.backend, &rollback) {
                        return Err(IpcError::BackendError(format!(
                            "{e} · ошибка отката WFP: {restore}"
                        )));
                    }
                    return Err(IpcError::BackendError(e));
                }
            }
        } else {
            let next = self.model.head.unwrap_or(0) + 1;
            self.model.checkpoint_in_memory(next);
            next
        };

        self.cleared = false;
        Ok(Response::RevisionCommitted {
            revision,
            added_filters: report.added,
            removed_filters: report.removed,
        })
    }
}

/// Processes a single framed IPC request on a stream and writes the typed response envelope.
pub fn serve_one<B: WfpBackend>(
    reader: &mut impl Read,
    writer: &mut impl Write,
    auth: &AuthContext,
    core: &mut ServiceCore<B>,
) -> Result<(), String> {
    let envelope = match read_request(reader) {
        Ok(env) => env,
        Err(err) => {
            let resp = ResponseEnvelope {
                version: PROTOCOL_VERSION,
                request_id: 0,
                result: Err(err),
            };
            return write_frame(writer, &resp);
        }
    };
    let RequestEnvelope {
        request_id,
        request,
        ..
    } = envelope;
    let resp = ResponseEnvelope {
        version: PROTOCOL_VERSION,
        request_id,
        result: core.handle(auth, request),
    };
    write_frame(writer, &resp)
}

/// Accepts one local Windows Named Pipe connection and serves one framed IPC request.
pub fn serve_pipe_once<B: WfpBackend>(
    pipe_name: &str,
    core: &mut ServiceCore<B>,
) -> Result<(), String> {
    let server = rivet_windows::pipe::PipeServer::create(pipe_name)?;
    let mut stream = server.accept()?;
    let mut reader = std::io::BufReader::new(&mut stream);
    let envelope = match read_request(&mut reader) {
        Ok(env) => env,
        Err(err) => {
            drop(reader);
            let resp = ResponseEnvelope {
                version: PROTOCOL_VERSION,
                request_id: 0,
                result: Err(err),
            };
            return write_frame(&mut stream, &resp);
        }
    };
    drop(reader);
    let peer = stream.client_identity()?;
    let auth = AuthContext {
        sid: peer.sid,
        session_id: peer.session_id,
        role: if peer.admin {
            rivet_ipc::ClientRole::Admin
        } else {
            rivet_ipc::ClientRole::Viewer
        },
    };
    let RequestEnvelope {
        request_id,
        request,
        ..
    } = envelope;
    let resp = ResponseEnvelope {
        version: PROTOCOL_VERSION,
        request_id,
        result: core.handle(&auth, request),
    };
    write_frame(&mut stream, &resp)
}
