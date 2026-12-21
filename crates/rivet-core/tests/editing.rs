use rivet_core::{Model, parse_remote};
use rivet_policy::{Action, Direction, Family, Flow};
use rivet_storage::Store;
use std::path::Path;
const XML: &[u8] = include_bytes!("../../../fixtures/demo.xml");
fn model() -> Model {
    Model::new(rivet_import::parse(XML).unwrap())
}
fn db() -> Store {
    Store::open(Path::new(":memory:"), XML).unwrap()
}
fn decision(m: &Model) -> Action {
    m.policy
        .explain(&Flow {
            app: r"C:\Demo\Client.exe",
            protocol: 6,
            direction: Direction::Out,
            remote: "192.168.1.10:443".parse().unwrap(),
        })
        .action
}

#[test]
fn inserting_application_keeps_rule_flags_aligned() {
    let mut m = model();
    let before = m.policy.rules.clone();
    let id = m.add_app(r"C:\Demo\Extra.exe").unwrap();
    assert!(!m.doc.flags[id]);
    assert_eq!(m.policy.rules, before);
    assert_eq!(m.add_app(r"c:\demo\EXTRA.EXE").unwrap(), id);
    assert_eq!(m.doc.apps.len(), 3);
    m.undo();
    assert_eq!(m.doc.apps.len(), 2);
    assert!(!m.dirty())
}
#[test]
fn invalid_application_leaves_model_unchanged() {
    let mut m = model();
    for path in [
        "",
        r"..\file.exe",
        r"C:\*.exe",
        r"\\server\app.exe",
        "D:/foo.exe",
    ] {
        assert!(m.add_app(path).is_err());
        assert!(!m.dirty())
    }
}
#[test]
fn precedence_changes_after_create_edit_and_delete() {
    let mut m = model();
    let mut r = m.doc.rules[0].clone();
    r.action = Action::Block;
    r.name = "Temporary".into();
    let id = m.put_rule(None, r.clone()).unwrap();
    assert_eq!(decision(&m), Action::Block);
    r.protocol = Some(17);
    m.put_rule(Some(id), r).unwrap();
    assert_eq!(decision(&m), Action::Allow);
    m.remove_rule(id).unwrap();
    assert!(!m.dirty());
    m.remove_rule(0).unwrap();
    assert_eq!(decision(&m), Action::Block);
    m.undo();
    assert_eq!(decision(&m), Action::Allow)
}
#[test]
fn disabled_rule_remains_disabled_after_edit() {
    let mut m = model();
    let mut r = m.doc.rules[2].clone();
    r.action = Action::Block;
    r.remote = parse_remote("*").unwrap();
    m.put_rule(Some(2), r).unwrap();
    assert_eq!(decision(&m), Action::Allow);
    assert_eq!(m.policy.rules.len(), 2)
}
#[test]
fn malformed_edit_is_atomic() {
    let mut m = model();
    let rule = m.doc.rules[0].clone();
    for case in 0..5 {
        let mut r = rule.clone();
        match case {
            0 => r.name = "  ".into(),
            1 => r.remote.clear(),
            2 => r.protocol = Some(255),
            3 => r.family = Family::V6,
            _ => r.apps.push(r"C:\Missing.exe".into()),
        }
        assert!(m.put_rule(Some(0), r).is_err());
        assert!(!m.dirty())
    }
    assert!(m.put_rule(Some(999), rule).is_err());
    assert!(m.remove_rule(999).is_err());
    assert!(!m.dirty())
}
#[test]
fn addresses_roundtrip() {
    for s in [
        "*",
        "443",
        "10.0.0.0/8; 192.168.1.1:53",
        "::1",
        "[2001:db8::1]:443",
        "2001:db8::/32",
    ] {
        let endpoints = parse_remote(s).unwrap();
        let text = endpoints
            .iter()
            .map(|e| e.input())
            .collect::<Vec<_>>()
            .join(";");
        assert_eq!(parse_remote(&text).unwrap(), endpoints)
    }
}
#[test]
fn implicit_wildcards_rejected() {
    for s in [
        "",
        "  ",
        "443;",
        "*;443",
        "65536",
        "1.2.3.4:99999",
        "10.0.0.0/33",
        "hostname",
    ] {
        assert!(parse_remote(s).is_err(), "{s}")
    }
}
#[test]
fn first_desktop_save_preserves_the_original_without_mutating_preview() {
    let db = db();
    let mut m = model();
    let original = m.doc.clone();
    m.add_app(r"C:\Demo\Added.exe").unwrap();
    let id = m.save_with_baseline(&db).unwrap();
    let versions = db.list().unwrap();
    assert_eq!(versions.len(), 2);
    let saved = m.doc.clone();
    let previous = m.revision(Some(&db), Some(versions[1].id)).unwrap();
    assert_eq!(previous, original);
    assert_eq!(m.doc, saved);
    assert_eq!(m.head, Some(id));
    assert!(!m.dirty());
    m.restore(Some(&db), Some(versions[1].id)).unwrap();
    assert!(m.dirty());
    m.undo();
    assert_eq!(m.doc, saved);
    m.add_app(r"C:\Demo\More.exe").unwrap();
    m.save_with_baseline(&db).unwrap();
    assert_eq!(db.list().unwrap().len(), 3);
}
#[test]
fn restore_complete_revisions_and_revert() {
    let db = db();
    let mut m = model();
    let one = m.save(&db).unwrap();
    m.add_app(r"D:\Новый.exe").unwrap();
    m.remove_rule(0).unwrap();
    let two = m.save(&db).unwrap();
    let mut reopened = model();
    reopened.load_head(&db).unwrap();
    assert_eq!(reopened.doc, m.doc);
    assert_eq!(reopened.head, Some(two));
    assert_eq!(decision(&reopened), Action::Block);
    reopened.restore(Some(&db), Some(one)).unwrap();
    assert_eq!(reopened.doc, model().doc);
    assert!(reopened.dirty());
    reopened.save(&db).unwrap();
    assert_eq!(db.list().unwrap().len(), 3);
    assert_eq!(decision(&reopened), Action::Allow)
}
#[test]
fn corrupt_document_does_not_replace_active_policy() {
    let mut m = model();
    let db = db();
    let id = db
        .commit(None, br#"{"apps":[],"rules":[],"flags":[true]}"#)
        .unwrap();
    assert!(m.restore(Some(&db), Some(id)).is_err());
    assert!(!m.dirty());
    assert_eq!(decision(&m), Action::Allow)
}
#[test]
fn two_editors_keep_their_unsaved_work() {
    let db = db();
    let mut left = model();
    let mut right = model();
    left.save(&db).unwrap();
    right.remove_rule(0).unwrap();
    assert!(right.save(&db).is_err());
    assert!(right.dirty());
    assert_eq!(decision(&right), Action::Block);
    assert_eq!(db.list().unwrap().len(), 1)
}

#[test]
fn zone_decisions_survive_storage_and_export_without_rules() {
    use rivet_policy::NetworkZone::*;
    let mut m = model();
    let path = r"C:\Tools\Chat.exe";
    let rules = m.doc.rules.clone();
    let count = m.doc.apps.len();
    let i = m.set_app_zone(path, Loopback, Action::Allow).unwrap();
    let db = db();
    m.save(&db).unwrap();
    let before = m.doc.clone();
    assert_eq!(
        m.set_app_zone(&path.to_ascii_lowercase(), Wan, Action::Allow)
            .unwrap(),
        i
    );
    assert_eq!(rivet_core::diff_documents(&before, &m.doc).apps_toggled, 1);
    m.set_app_zone(path, Lan, Action::Block).unwrap();
    m.save(&db).unwrap();
    assert_eq!(m.doc.apps.len(), count + 1);
    assert_eq!(m.doc.rules, rules);
    assert!(!m.doc.flags[i]);
    let mut restored = model();
    restored.load_head(&db).unwrap();
    assert_eq!(restored.doc, m.doc);
    let backup = Model::from_backup(&m.backup().unwrap()).unwrap();
    assert_eq!(backup.policy.app_zones, m.policy.app_zones);
    let xml = rivet_import::export_xml(&m.to_profile());
    let imported = rivet_import::parse(xml.as_bytes()).unwrap();
    assert_eq!(imported.policy.app_zones, m.policy.app_zones);
    m.remove_app(i).unwrap();
    assert!(m.policy.app_zones.is_empty());
}

#[test]
fn full_access_clears_previous_zone_exceptions() {
    use rivet_policy::NetworkZone::*;
    let mut m = model();
    let path = r"C:\Tools\Chat.exe";
    let i = m.set_app_zone(path, Wan, Action::Allow).unwrap();
    m.set_app_zone(path, Wan, Action::Block).unwrap();
    assert_eq!(
        m.policy.app_zones[&path.to_ascii_lowercase()][&Wan],
        Action::Block
    );
    assert!(m.set_app_access(i, true));
    m.rebuild();
    assert!(m.policy.app_zones.is_empty());
    assert!(m.policy.allowed_apps.iter().any(|a| a == path));
}

#[test]
fn reset_single_zone_preserves_other_decisions_and_removes_empty_map() {
    use rivet_policy::NetworkZone::*;
    let mut m = model();
    let path = r"C:\Tools\Chat.exe";
    m.set_app_zone(path, Loopback, Action::Allow).unwrap();
    m.set_app_zone(path, Wan, Action::Block).unwrap();
    let key = path.to_ascii_lowercase();
    m.clear_app_zone(&key, Wan);
    assert_eq!(m.policy.app_zones[&key], [(Loopback, Action::Allow)].into());
    m.clear_app_zone(path, Loopback);
    assert!(m.policy.app_zones.is_empty());
    assert!(m.backup().is_ok());
}

#[test]
fn yandex_music_uses_one_identity_for_disk_and_wfp_paths() {
    use rivet_policy::NetworkZone::*;
    let mut m = model();
    let disk = r"C:\Программы\YandexMusic\Яндекс Музыка.exe";
    let event = disk.to_lowercase();
    let i = m.add_app(disk).unwrap();
    let rules = m.doc.rules.len();
    assert_eq!(i, m.set_app_zone(&event, Loopback, Action::Allow).unwrap());
    assert_eq!(i, m.set_app_zone(disk, Loopback, Action::Allow).unwrap());
    assert_eq!(m.doc.rules.len(), rules);
    let restored = Model::from_backup(&m.backup().unwrap()).unwrap();
    for app in [disk, event.as_str()] {
        for (remote, expected) in [
            ("127.0.0.1:10808", Action::Allow),
            ("[::1]:10808", Action::Allow),
            ("203.0.113.1:443", Action::Block),
        ] {
            let flow = Flow {
                app,
                remote: remote.parse().unwrap(),
                direction: Direction::Out,
                protocol: 6,
            };
            assert_eq!(restored.policy.explain(&flow).action, expected);
        }
    }
}
