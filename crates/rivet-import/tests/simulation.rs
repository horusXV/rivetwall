use rivet_import::parse;
use rivet_policy::{Action, Direction, Flow};
const DEMO: &[u8] = include_bytes!("../../../fixtures/demo.xml");
const CLIENT: &str = r"C:\Demo\Client.exe";

fn check(xml: &[u8], app: &str, endpoint: &str, protocol: u8, direction: Direction) -> Action {
    parse(xml)
        .unwrap()
        .policy
        .explain(&Flow {
            app,
            remote: endpoint.parse().unwrap(),
            protocol,
            direction,
        })
        .action
}

#[test]
fn demo_inventory() {
    let p = parse(DEMO).unwrap();
    assert_eq!(
        (
            p.version,
            p.apps.len(),
            p.policy.rules.len(),
            p.disabled.len()
        ),
        (6, 2, 2, 1)
    );
}
#[test]
fn exact_connection() {
    for (app, target, proto, dir, expected) in [
        (
            r"c:\demo\CLIENT.exe",
            "192.168.1.10:443",
            6,
            Direction::Out,
            Action::Allow,
        ),
        (CLIENT, "192.168.1.11:443", 6, Direction::Out, Action::Block),
        (CLIENT, "192.168.1.10:80", 6, Direction::Out, Action::Block),
        (
            CLIENT,
            "192.168.1.10:443",
            17,
            Direction::Out,
            Action::Block,
        ),
        (CLIENT, "192.168.1.10:443", 6, Direction::In, Action::Block),
        (
            r"C:\Other\Client.exe",
            "192.168.1.10:443",
            6,
            Direction::Out,
            Action::Block,
        ),
    ] {
        assert_eq!(
            check(DEMO, app, target, proto, dir),
            expected,
            "{app} {target} {proto} {dir:?}"
        )
    }
}
#[test]
fn explicit_block_overrides_app() {
    let p = parse(DEMO).unwrap();
    let f = Flow {
        app: r"C:\Demo\Browser.exe",
        remote: "192.168.50.18:443".parse().unwrap(),
        direction: Direction::Out,
        protocol: 6,
    };
    let d = p.policy.explain(&f);
    assert_eq!(d.action, Action::Block);
    assert_eq!(d.matches.len(), 2);
    assert_eq!(d.reason, "Запрет гостевой сети");
    assert_eq!(
        p.policy
            .explain(&Flow {
                remote: "192.168.51.18:443".parse().unwrap(),
                ..f
            })
            .action,
        Action::Allow
    );
}
fn profile(rules: &str) -> String {
    format!(r#"<root type="3" version="5"><rules_custom>{rules}</rules_custom></root>"#)
}
#[test]
fn order_does_not_override_priority() {
    let allow = r#"<item name="A" is_enabled="1" rule="443"/>"#;
    let block = r#"<item name="B" is_enabled="true" is_block="true" rule="192.168.1.0/24"/>"#;
    for pair in [format!("{allow}{block}"), format!("{block}{allow}")] {
        assert_eq!(
            check(
                profile(&pair).as_bytes(),
                CLIENT,
                "192.168.1.60:443",
                6,
                Direction::Out
            ),
            Action::Block
        );
    }
}
#[test]
fn ipv6_udp_and_lists() {
    let s = profile(
        r#"<item name="DNS" is_enabled="true" apps="C:\Demo\Client.exe|D:\Dns.exe" version="23" protocol="17" dir="2" rule="[2001:db8::1]:53;2001:db8:1::/48"/>"#,
    );
    for addr in ["[2001:db8::1]:53", "[2001:db8:1::a]:88"] {
        assert_eq!(
            check(s.as_bytes(), r"D:\Dns.exe", addr, 17, Direction::In),
            Action::Allow
        )
    }
    assert_eq!(
        check(s.as_bytes(), CLIENT, "[2001:db8::1]:54", 17, Direction::Out),
        Action::Block
    )
}
#[test]
fn unknown_constraints_never_widen_access() {
    for attr in [
        r#"rule_local="bad""#,
        r#"dir="7""#,
        r#"protocol="999""#,
        r#"apps="""#,
        r#"rule="443;;""#,
        r#"rule="443;;80""#,
        r#"rule=";""#,
        r#"is_block="yes""#,
        r#"rule="host.test""#,
        r#"version="4""#,
        r#"apps="%TEMP%\test.exe""#,
    ] {
        let xml = profile(&format!(r#"<item name="X" is_enabled="true" {attr}/>"#));
        assert!(parse(xml.as_bytes()).is_err(), "{attr}")
    }
}
#[test]
fn reject_conflicting_app_paths() {
    let xml = br#"<root type="3" version="6"><apps>
        <item path="C:\A.exe" is_enabled="true"/><item path="c:\a.exe"/>
    </apps></root>"#;
    assert!(parse(xml).is_err());
}

#[test]
fn reject_invalid_inputs() {
    for xml in [
        "SWC1...",
        "<root",
        r#"<root type="4" version="6"/>"#,
        r#"<root type="3" version="7"/>"#,
        r#"<!DOCTYPE root [<!ENTITY x "x">]><root type="3" version="6"/>"#,
        r#"<root type="3" version="6"><rules_config><item name="UnknownSystemRule"/></rules_config></root>"#,
        r#"<root type="3" version="6"><apps/><apps/></root>"#,
    ] {
        assert!(parse(xml.as_bytes()).is_err(), "{xml}")
    }
}
