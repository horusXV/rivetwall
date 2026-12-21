use rivet_core::Model;
use rivet_ipc::{
    AuthContext, ClientRole, IpcError, PROTOCOL_VERSION, Request, RequestEnvelope, Response,
    ResponseEnvelope, read_frame, write_frame,
};
use rivet_policy::{Action, Direction, Family, Rule};
use rivet_service::{ServiceCore, serve_one};
use rivet_wfp::{FaultInjection, MockWfpBackend};
use std::io::Cursor;

fn admin() -> AuthContext {
    AuthContext {
        sid: "S-1-5-32-544".into(),
        session_id: 1,
        role: ClientRole::Admin,
    }
}

fn viewer() -> AuthContext {
    AuthContext {
        sid: "S-1-5-21-1001".into(),
        session_id: 2,
        role: ClientRole::Viewer,
    }
}

fn make_service() -> ServiceCore<MockWfpBackend> {
    let bytes = include_bytes!("../../../fixtures/demo.xml");
    let model = Model::new(rivet_import::parse(bytes).unwrap());
    let mut core = ServiceCore::new(model, None, MockWfpBackend::default(), true, true);
    core.sync_backend().unwrap();
    core
}

#[test]
fn viewer_cannot_mutate_while_admin_commits_and_stale_revision_fails() {
    let mut core = make_service();

    // Viewer can read status and explain flows.
    let status = core.handle(&viewer(), Request::GetStatus).unwrap();
    assert!(matches!(
        status,
        Response::Status {
            active_revision: None,
            simulation_only: true,
            ..
        }
    ));

    // Viewer cannot mutate policy.
    let denied = core.handle(
        &viewer(),
        Request::SetAppAllowed {
            expected_revision: None,
            app: r"C:\Demo\Mail.exe".into(),
            allowed: true,
        },
    );
    assert!(matches!(denied, Err(IpcError::Unauthorized { .. })));

    // Admin commits revision 1.
    let committed = core
        .handle(
            &admin(),
            Request::SetAppAllowed {
                expected_revision: None,
                app: r"C:\Demo\Mail.exe".into(),
                allowed: true,
            },
        )
        .unwrap();
    assert!(matches!(
        committed,
        Response::RevisionCommitted {
            revision: 1,
            added_filters: 4,
            removed_filters: 0,
        }
    ));

    // Stale writer still expecting revision None is rejected.
    let conflict = core.handle(
        &admin(),
        Request::SetAppAllowed {
            expected_revision: None,
            app: r"C:\Demo\Sync.exe".into(),
            allowed: true,
        },
    );
    assert_eq!(
        conflict,
        Err(IpcError::RevisionConflict {
            expected: None,
            actual: Some(1),
        })
    );
}

#[test]
fn wfp_transaction_failure_rolls_back_in_memory_model() {
    let mut core = make_service();
    let apps_before = core.model.doc.apps.len();

    core.backend.fault = FaultInjection::FailCommit;
    let err = core.handle(
        &admin(),
        Request::UpsertRule {
            expected_revision: None,
            index: None,
            rule: Rule {
                name: "Block 443".into(),
                apps: vec![r"C:\Demo\NewApp.exe".into()],
                direction: Direction::Out,
                protocol: Some(6),
                family: Family::V4,
                remote: vec!["443".parse().unwrap()],
                action: Action::Block,
                ..Rule::default_empty()
            },
        },
    );
    assert!(matches!(err, Err(IpcError::BackendError(_))));
    // In-memory model must be rolled back to match backend state.
    assert_eq!(core.model.doc.apps.len(), apps_before);
    assert_eq!(core.model.head, None);
}

#[test]
fn framed_stream_roundtrip_and_emergency_clean_wfp() {
    let mut core = make_service();
    let req = RequestEnvelope {
        version: PROTOCOL_VERSION,
        request_id: 7,
        request: Request::CleanWfp,
    };
    let mut input = Vec::new();
    write_frame(&mut input, &req).unwrap();
    let mut output = Vec::new();

    serve_one(&mut Cursor::new(&input), &mut output, &admin(), &mut core).unwrap();
    let resp: ResponseEnvelope = read_frame(&mut Cursor::new(&output)).unwrap();
    assert_eq!(resp.request_id, 7);
    assert!(matches!(
        resp.result,
        Ok(Response::WfpCleaned { removed_filters }) if removed_filters > 0
    ));
    assert_eq!(core.backend.active_count(), 0);
}
#[test]
fn profile_publication_is_authorized_validated_and_revision_checked() {
    let mut core = make_service();
    let mut doc = core.model.doc.clone();
    doc.flags[0] = !doc.flags[0];
    let mut candidate =
        Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
    candidate.doc = doc.clone();
    let req = Request::PublishProfile {
        expected_revision: None,
        document: String::from_utf8(candidate.backup().unwrap()).unwrap(),
    };
    assert!(matches!(
        core.handle(&viewer(), req.clone()),
        Err(IpcError::Unauthorized { .. })
    ));
    let before = core.backend.tx_begun;
    assert!(matches!(
        core.handle(
            &admin(),
            Request::PublishProfile {
                expected_revision: None,
                document: "{}".into()
            }
        ),
        Err(IpcError::InvalidRequest(_))
    ));
    assert_eq!(core.backend.tx_begun, before);
    assert!(matches!(
        core.handle(&admin(), req.clone()),
        Ok(Response::RevisionCommitted { revision: 1, .. })
    ));
    assert_eq!(core.model.doc, doc);
    assert!(matches!(
        core.handle(&admin(), req),
        Err(IpcError::RevisionConflict { .. })
    ));
}

#[test]
fn failed_publication_keeps_previous_revision_and_filters() {
    let mut core = make_service();
    let before = core.model.doc.clone();
    let active = core.backend.active_count();
    let next =
        Model::new(rivet_import::parse(include_bytes!("../../../fixtures/desktop.xml")).unwrap());
    core.backend.fault = FaultInjection::FailCommit;
    let err = core.handle(
        &admin(),
        Request::PublishProfile {
            expected_revision: None,
            document: String::from_utf8(next.backup().unwrap()).unwrap(),
        },
    );
    assert!(matches!(err, Err(IpcError::BackendError(_))));
    assert_eq!(core.model.head, None);
    assert_eq!(core.model.doc, before);
    assert_eq!(core.backend.active_count(), active);
}

#[test]
fn timer_expiry_commits_once() {
    let mut core = make_service();
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    core.model.doc.rules[0].expires_at = Some(expiry);
    core.model.rebuild();
    core.sync_backend().unwrap();
    assert_eq!(core.expire(expiry - 1).unwrap(), 0);
    assert_eq!(core.expire(expiry).unwrap(), 1);
    assert_eq!(core.expire(expiry + 1).unwrap(), 0);
    assert_eq!(core.model.head, Some(1));
    assert!(!core.model.doc.flags[core.model.doc.apps.len()]);
}
#[test]
fn stopping_drops_temporary_permits_without_reinstalling_cleaned_policy() {
    let mut core = make_service();
    let base = core.backend.active_count();
    let rule = Rule {
        name: "Timed test".into(),
        action: Action::Allow,
        remote: vec!["198.51.100.99:54789".parse().unwrap()],
        protocol: Some(6),
        expires_at: Some(u64::MAX),
        ..Rule::default_empty()
    };
    core.model.put_rule(None, rule).unwrap();
    core.sync_backend().unwrap();
    assert!(core.backend.active_count() > base);
    core.prepare_stop().unwrap();
    assert_eq!(core.backend.active_count(), base);
    core.sync_backend().unwrap();
    core.handle(&admin(), Request::CleanWfp).unwrap();
    assert_eq!(core.expire(u64::MAX).unwrap(), 0);
    core.prepare_stop().unwrap();
    assert_eq!(core.backend.active_count(), 0);
}

#[test]
fn concurrent_database_revision_restores_original_filters() {
    use rivet_wfp::WfpBackend;
    let mut core = make_service();
    let db = rivet_storage::Store::open(std::path::Path::new(":memory:"), b"test").unwrap();
    let before = core.backend.list_filters().unwrap();
    let id = core.model.save(&db).unwrap();
    let previous = core.model.doc.clone();
    db.commit(Some(id), &core.model.backup().unwrap()).unwrap();
    core.store = Some(db);
    let req = Request::SetAppAllowed {
        expected_revision: Some(id),
        app: r"C:\Demo\NewApp.exe".into(),
        allowed: true,
    };
    assert!(matches!(
        core.handle(&admin(), req),
        Err(IpcError::BackendError(_))
    ));
    assert_eq!(core.backend.list_filters().unwrap(), before);
    assert_eq!(core.model.doc, previous);
    assert_eq!(core.model.head, Some(id));
}

#[test]
fn failed_second_mutation_keeps_first_in_memory_revision() {
    let mut core = make_service();
    let request = |rev, allowed| Request::SetAppAllowed {
        expected_revision: rev,
        app: r"C:\Demo\NewApp.exe".into(),
        allowed,
    };
    core.handle(&admin(), request(None, true)).unwrap();
    let previous = core.model.doc.clone();
    core.backend.fault = FaultInjection::FailCommit;
    assert!(core.handle(&admin(), request(Some(1), false)).is_err());
    assert_eq!(core.model.doc, previous);
    assert_eq!(core.model.head, Some(1));
}

fn timer_request(minutes: Option<u64>) -> Request {
    Request::TemporaryAccess {
        app: r"C:\Demo\Client.exe".into(),
        minutes,
        expected_revision: None,
    }
}

fn activity(core: &mut ServiceCore<MockWfpBackend>) -> Response {
    core.handle(
        &admin(),
        Request::GetActivity {
            after: 0,
            include_events: false,
        },
    )
    .unwrap()
}

#[test]
fn timer_requests_require_admin_and_matching_revision() {
    let mut core = make_service();
    assert!(matches!(
        core.handle(&viewer(), timer_request(Some(5))),
        Err(IpcError::Unauthorized { .. })
    ));
    assert!(matches!(
        core.handle(
            &viewer(),
            Request::GetActivity {
                after: 0,
                include_events: true
            }
        ),
        Err(IpcError::Unauthorized { .. })
    ));
    core.model.head = Some(42);
    assert!(matches!(
        core.handle(&admin(), timer_request(Some(5))),
        Err(IpcError::RevisionConflict { .. })
    ));
}

#[test]
fn invalid_or_unknown_timer_targets_fail_closed() {
    let mut core = make_service();
    for path in [
        r"C:\Other.exe",
        r"C:\Demo\Browser.exe",
        "System",
        r"C:\*.exe",
    ] {
        assert!(
            core.handle(
                &admin(),
                Request::TemporaryAccess {
                    app: path.into(),
                    minutes: Some(5),
                    expected_revision: None
                }
            )
            .is_err()
        );
    }
    for min in [1, 4, 31, u64::MAX] {
        assert!(core.handle(&admin(), timer_request(Some(min))).is_err());
    }
    assert!(matches!(activity(&mut core),Response::Activity{timers,..} if timers.is_empty()));
}

#[test]
fn quick_grants_survive_client_reconnect_and_expire_without_policy_edits() {
    let mut core = make_service();
    let before = core.model.doc.clone();
    core.handle(&admin(), timer_request(Some(5))).unwrap();
    assert!(core.handle(&admin(), timer_request(Some(15))).is_err());
    core.activity
        .tick(std::time::Instant::now() + std::time::Duration::from_secs(240));
    assert!(matches!(activity(&mut core),Response::Activity{timers,..} if timers.len()==1));
    core.activity
        .tick(std::time::Instant::now() + std::time::Duration::from_secs(301));
    assert!(matches!(activity(&mut core),Response::Activity{timers,..} if timers.is_empty()));
    assert_eq!(core.model.doc, before);
    assert_eq!(core.model.head, None);
}

#[test]
fn cancel_cleanup_and_new_policy_revoke_existing_grants() {
    let mut core = make_service();
    core.handle(&admin(), timer_request(Some(30))).unwrap();
    core.handle(&admin(), timer_request(None)).unwrap();
    assert!(core.handle(&admin(), timer_request(None)).is_err());
    core.handle(&admin(), timer_request(Some(15))).unwrap();
    core.handle(&admin(), Request::CleanWfp).unwrap();
    assert!(matches!(activity(&mut core),Response::Activity{timers,..} if timers.is_empty()));
    assert!(core.handle(&admin(), timer_request(Some(5))).is_err());
    core.sync_backend().unwrap();
    core.handle(&admin(), timer_request(Some(5))).unwrap();
    core.handle(
        &admin(),
        Request::PublishProfile {
            expected_revision: None,
            document: String::from_utf8(core.model.backup().unwrap()).unwrap(),
        },
    )
    .unwrap();
    assert!(matches!(activity(&mut core),Response::Activity{timers,..} if timers.is_empty()));
}

#[test]
fn get_profile_requires_admin_and_returns_latest_document() {
    let mut core = make_service();
    assert!(matches!(
        core.handle(&viewer(), Request::GetProfile),
        Err(IpcError::Unauthorized { .. })
    ));
    core.handle(
        &admin(),
        Request::SetAppAllowed {
            expected_revision: None,
            app: r"C:\Demo\Pulled.exe".into(),
            allowed: true,
        },
    )
    .unwrap();
    let Response::Profile { revision, document } =
        core.handle(&admin(), Request::GetProfile).unwrap()
    else {
        panic!("expected Profile response");
    };
    assert_eq!(revision, Some(1));
    let restored = Model::from_backup(document.as_bytes()).unwrap();
    assert!(
        restored
            .policy
            .allowed_apps
            .iter()
            .any(|a| a.eq_ignore_ascii_case(r"C:\Demo\Pulled.exe"))
    );
}

#[test]
fn published_zone_access_and_global_reset_are_applied_by_service() {
    let mut core = make_service();
    let mut candidate = Model::from_backup(&core.model.backup().unwrap()).unwrap();
    let app = r"C:\Tools\Chat.exe";
    let rules = candidate.doc.rules.clone();
    candidate
        .set_app_zone(app, rivet_policy::NetworkZone::Wan, Action::Allow)
        .unwrap();
    core.handle(
        &admin(),
        Request::PublishProfile {
            expected_revision: None,
            document: String::from_utf8(candidate.backup().unwrap()).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(core.model.policy.app_zones, candidate.policy.app_zones);
    assert_eq!(core.model.doc.rules, rules);
    core.handle(
        &admin(),
        Request::SetAppAllowed {
            expected_revision: Some(1),
            app: app.into(),
            allowed: false,
        },
    )
    .unwrap();
    assert!(core.model.policy.app_zones.is_empty());
}
