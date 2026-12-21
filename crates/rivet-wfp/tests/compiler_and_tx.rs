use rivet_policy::{Action, Direction, Family, Flow, Policy, Rule};
use rivet_wfp::{FaultInjection, MockWfpBackend, TxError, WfpBackend, apply_plan, compile};
use std::net::SocketAddr;

fn sample_policy() -> Policy {
    Policy {
        allowed_apps: vec![r"C:\Demo\Browser.exe".into()],
        rules: vec![
            Rule {
                name: "Allow LAN HTTPS".into(),
                apps: vec![r"C:\Demo\Client.exe".into()],
                direction: Direction::Out,
                protocol: Some(6),
                family: Family::V4,
                remote: vec![
                    "192.168.1.0/25".parse().unwrap(),
                    "192.168.1.128/25".parse().unwrap(),
                ],
                action: Action::Allow,
                ..Rule::default_empty()
            },
            Rule {
                name: "Block Browser Telemetry".into(),
                apps: vec![r"C:\Demo\Browser.exe".into()],
                direction: Direction::Out,
                protocol: Some(6),
                family: Family::Any,
                remote: vec!["203.0.113.15:443".parse().unwrap()],
                action: Action::Block,
                ..Rule::default_empty()
            },
            Rule {
                name: "Block Inbound HTTP".into(),
                apps: vec![],
                direction: Direction::In,
                protocol: Some(6),
                family: Family::Any,
                remote: vec!["80".parse().unwrap()],
                action: Action::Block,
                ..Rule::default_empty()
            },
        ],
        ..Policy::default()
    }
}

#[test]
fn compiled_plan_matches_policy_explain_for_all_probe_flows() {
    let policy = sample_policy();
    let plan = compile(&policy);

    // Adjacent /25 CIDRs for Client.exe must collapse into a single range filter.
    assert_eq!(plan.stats.aggregated_ranges, 2); // 1 collapsed LAN range + 1 telemetry IP

    let probes: [(&str, Direction, u8, &str); 8] = [
        (r"C:\Demo\Client.exe", Direction::Out, 6, "192.168.1.10:443"),
        (r"C:\Demo\Client.exe", Direction::Out, 6, "192.168.1.200:80"),
        (r"C:\Demo\Client.exe", Direction::Out, 6, "203.0.113.15:443"),
        (
            r"C:\Demo\Browser.exe",
            Direction::Out,
            6,
            "203.0.113.15:443",
        ),
        (r"C:\Demo\Browser.exe", Direction::Out, 6, "203.0.113.15:80"),
        (r"C:\Demo\Browser.exe", Direction::In, 6, "198.51.100.1:80"),
        (r"C:\Demo\Browser.exe", Direction::In, 6, "[2001:db8::1]:80"),
        (r"C:\Demo\Unknown.exe", Direction::Out, 17, "1.1.1.1:53"),
    ];

    for (app, direction, protocol, addr) in probes {
        let remote: SocketAddr = addr.parse().unwrap();
        let flow = Flow {
            app,
            direction,
            protocol,
            remote,
        };
        let expected = policy.explain(&flow);
        let compiled = plan.evaluate(&flow).expect("default block always matches");
        assert_eq!(
            compiled.action, expected.action,
            "mismatch for {app} {direction:?} {protocol} {addr}: compiled={compiled:?}, expected={expected:?}"
        );
    }
}

#[test]
fn transaction_apply_is_idempotent_and_minimal_diff() {
    let mut backend = MockWfpBackend::default();
    let mut policy = sample_policy();
    let plan1 = compile(&policy);

    let r1 = apply_plan(&mut backend, &plan1).unwrap();
    assert_eq!(r1.added, plan1.filters.len());
    assert_eq!(r1.removed, 0);
    assert!(r1.verified);

    // Second apply with unchanged plan must be a no-op (no transaction opened).
    let r2 = apply_plan(&mut backend, &plan1).unwrap();
    assert_eq!(r2.added, 0);
    assert_eq!(r2.removed, 0);
    assert_eq!(backend.tx_begun, 1);

    // Adding one allowed app adds only its 4 layer filters and leaves everything else untouched.
    policy.allowed_apps.push(r"C:\Demo\Mail.exe".into());
    let plan2 = compile(&policy);
    let r3 = apply_plan(&mut backend, &plan2).unwrap();
    assert_eq!(r3.added, 4);
    assert_eq!(r3.removed, 0);
    assert_eq!(r3.unchanged, plan1.filters.len());
    assert_eq!(backend.active_count(), plan2.filters.len());
}

#[test]
fn begin_failure_leaves_existing_filters_untouched() {
    let mut backend = MockWfpBackend::default();
    let plan1 = compile(&sample_policy());
    apply_plan(&mut backend, &plan1).unwrap();

    backend.fault = FaultInjection::FailBegin;
    let empty_plan = compile(&Policy::default());
    let err = apply_plan(&mut backend, &empty_plan).unwrap_err();
    assert!(matches!(err, TxError::BeginFailed(_)));
    assert_eq!(backend.tx_aborted, 0);
    assert_eq!(backend.active_count(), plan1.filters.len());
}

#[test]
fn add_delete_and_commit_failures_abort_and_preserve_previous_state() {
    let plan1 = compile(&sample_policy());
    let mut modified = sample_policy();
    modified.allowed_apps.clear();
    modified.allowed_apps.push(r"C:\Demo\Sync.exe".into());
    let plan2 = compile(&modified);

    for fault in [
        FaultInjection::FailAddAt(1),
        FaultInjection::FailDeleteAt(0),
        FaultInjection::FailCommit,
    ] {
        let mut backend = MockWfpBackend::default();
        apply_plan(&mut backend, &plan1).unwrap();
        let before = backend.list_filters().unwrap();

        backend.fault = fault;
        let result = apply_plan(&mut backend, &plan2);
        assert!(result.is_err(), "expected error for {fault:?}");
        assert_eq!(backend.tx_aborted, 1, "expected abort for {fault:?}");
        assert_eq!(
            backend.list_filters().unwrap(),
            before,
            "state must remain intact after {fault:?}"
        );
    }
}

#[test]
fn refresh_replaces_identical_filters_and_rolls_back_on_failure() {
    let mut backend = MockWfpBackend::default();
    let plan = compile(&sample_policy());
    apply_plan(&mut backend, &plan).unwrap();
    let before = backend.list_filters().unwrap();
    let report = rivet_wfp::transaction::reapply(&mut backend, &plan).unwrap();
    assert_eq!(report.added, before.len());
    assert_eq!(report.removed, before.len());
    for fault in [
        FaultInjection::FailDeleteAt(0),
        FaultInjection::FailAddAt(1),
        FaultInjection::FailCommit,
    ] {
        backend.fault = fault;
        assert!(rivet_wfp::transaction::reapply(&mut backend, &plan).is_err());
        assert_eq!(backend.list_filters().unwrap(), before);
    }
}
#[test]
fn post_commit_drift_is_detected() {
    let mut backend = MockWfpBackend::with_fault(FaultInjection::CorruptAfterCommit);
    let plan = compile(&sample_policy());
    let err = apply_plan(&mut backend, &plan).unwrap_err();
    assert!(matches!(err, TxError::VerificationMismatch { .. }));
}

#[test]
fn compiled_profiles_and_defaults_match_policy_explain() {
    use rivet_policy::NetworkProfile;
    let probes = [
        ("203.0.113.10:443", Direction::Out),
        ("192.168.1.5:8080", Direction::In),
        ("100.64.1.5:443", Direction::Out),
        ("127.0.0.1:8080", Direction::Out),
        ("[2001:db8::1]:443", Direction::Out),
        ("[::1]:8080", Direction::In),
    ];
    for profile in [
        NetworkProfile::Standard,
        NetworkProfile::Public,
        NetworkProfile::VpnOnly,
        NetworkProfile::Offline,
    ] {
        for (block_outbound, block_inbound, allow_loopback) in [
            (true, true, false),
            (false, true, true),
            (true, false, true),
        ] {
            let mut policy = sample_policy();
            policy.network_profile = profile;
            policy.block_outbound = block_outbound;
            policy.block_inbound = block_inbound;
            policy.allow_loopback = allow_loopback;
            let plan = compile(&policy);
            for (addr, direction) in probes {
                let flow = Flow {
                    app: r"C:\Demo\Unknown.exe",
                    direction,
                    protocol: 6,
                    remote: addr.parse().unwrap(),
                };
                let expected = policy.explain(&flow).action;
                let actual = plan.evaluate(&flow).expect("matching filter").action;
                assert_eq!(
                    actual, expected,
                    "mismatch for {profile:?} out={block_outbound} in={block_inbound} lo={allow_loopback} {addr} {direction:?}"
                );
            }
        }
    }
}

#[test]
fn zones_match_policy_in_both_directions_and_never_grant_other_apps() {
    use rivet_policy::NetworkZone::*;
    let mut p = Policy::default();
    let app = r"C:\Tools\Chat.exe";
    p.app_zones.insert(
        app.to_ascii_lowercase(),
        [
            (Loopback, Action::Allow),
            (Wan, Action::Allow),
            (Cgnat, Action::Block),
        ]
        .into(),
    );
    let plan = compile(&p);
    assert!(p.rules.is_empty());
    for direction in [Direction::In, Direction::Out] {
        for (remote, expected) in [
            ("127.0.0.1:80", Action::Allow),
            ("[::1]:80", Action::Allow),
            ("203.0.113.1:443", Action::Allow),
            ("[2001:db8::1]:443", Action::Allow),
            ("192.168.1.1:53", Action::Block),
            ("[fe80::1]:80", Action::Block),
            ("100.64.10.1:443", Action::Block),
        ] {
            let flow = Flow {
                app,
                remote: remote.parse().unwrap(),
                direction,
                protocol: 17,
            };
            assert_eq!(p.explain(&flow).action, expected);
            assert_eq!(plan.evaluate(&flow).unwrap().action, expected, "{remote}");
            let other = Flow {
                app: r"C:\Other.exe",
                ..flow
            };
            assert_eq!(plan.evaluate(&other).unwrap().action, Action::Block);
        }
    }
}

#[test]
fn explicit_endpoint_beats_zone_but_zone_beats_global_loopback() {
    let app = r"C:\Tools\Chat.exe";
    let mut p = Policy {
        allow_loopback: true,
        allowed_apps: vec![app.into()],
        ..Default::default()
    };
    p.app_zones.insert(
        app.to_ascii_lowercase(),
        [(rivet_policy::NetworkZone::Loopback, Action::Block)].into(),
    );
    p.rules.push(Rule {
        name: "specific".into(),
        apps: vec![app.into()],
        remote: vec!["127.0.0.1:80".parse().unwrap()],
        action: Action::Allow,
        ..Rule::default_empty()
    });
    let plan = compile(&p);
    for (remote, expected) in [
        ("127.0.0.1:80", Action::Allow),
        ("127.0.0.1:81", Action::Block),
        ("[::1]:80", Action::Block),
    ] {
        let flow = Flow {
            app,
            remote: remote.parse().unwrap(),
            direction: Direction::Out,
            protocol: 6,
        };
        assert_eq!(p.explain(&flow).action, expected);
        assert_eq!(plan.evaluate(&flow).unwrap().action, expected);
    }
}

#[test]
fn actual_wfp_ranges_intersect_zone_and_address_even_without_simulator_checks() {
    use rivet_policy::NetworkZone::*;
    for (cidr, zone, inside, outside) in [
        ("192.168.0.0/15", Lan, "192.168.1.1", "192.169.1.1"),
        ("192.168.0.0/15", Wan, "192.169.1.1", "192.168.1.1"),
        ("fe00::/8", LinkLocal, "fe80::1", "fe00::1"),
    ] {
        let mut policy = Policy::default();
        policy.rules.push(Rule {
            name: "bounded".into(),
            action: Action::Allow,
            remote: vec![cidr.parse().unwrap()],
            zone: Some(zone),
            ..Rule::default_empty()
        });
        let plan = compile(&policy);
        let ranges: Vec<_> = plan
            .filters
            .iter()
            .filter(|f| f.action == Action::Allow)
            .map(|f| f.remote_range.unwrap())
            .collect();
        assert!(ranges.iter().any(|r| r.contains(inside.parse().unwrap())));
        assert!(!ranges.iter().any(|r| r.contains(outside.parse().unwrap())));
    }
}

#[test]
fn incompatible_local_address_family_cannot_become_wildcard() {
    for local in ["127.0.0.1:53", "[::1]:53"] {
        let mut policy = Policy::default();
        policy.rules.push(Rule {
            name: "local DNS".into(),
            action: Action::Allow,
            local: vec![local.parse().unwrap()],
            ..Rule::default_empty()
        });
        let plan = compile(&policy);
        let allowed: Vec<_> = plan
            .filters
            .iter()
            .filter(|f| f.action == Action::Allow)
            .collect();
        assert_eq!(allowed.len(), 1);
        assert!(
            allowed[0]
                .local_range
                .unwrap()
                .contains(local.parse::<SocketAddr>().unwrap().ip())
        );
    }
}
