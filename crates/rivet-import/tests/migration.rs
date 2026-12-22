use rivet_import::{ContainerFormat, analyze, detect_format, export_xml, parse, write_atomic};

#[test]
fn utf8_bom_profile_is_parsed_and_reported() {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(include_bytes!("../../../fixtures/demo.xml"));
    let (profile, report) = analyze(&bytes).unwrap();
    assert_eq!(report.format, ContainerFormat::Utf8BomXml);
    assert_eq!(report.apps_count, profile.apps.len());
    assert_eq!(report.enabled_rules_count, profile.policy.rules.len());
}

#[test]
fn swc_container_is_detected_and_never_approximated() {
    let swc = b"SWC\x01compressed-payload";
    assert_eq!(
        detect_format(swc),
        ContainerFormat::SwcContainer {
            version_byte: Some(1)
        }
    );
    let err = parse(swc).unwrap_err();
    assert!(err.contains("SWC"));
}

#[test]
fn export_xml_and_atomic_write_roundtrip_cleanly() {
    let original = parse(include_bytes!("../../../fixtures/desktop.xml")).unwrap();
    let exported = export_xml(&original);

    let tmp_dir = std::env::temp_dir().join(format!("rivet-import-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let target = tmp_dir.join("exported.xml");
    write_atomic(&target, exported.as_bytes()).unwrap();

    let reloaded = rivet_import::load(&target).unwrap();
    let _ = std::fs::remove_file(&target);
    let _ = std::fs::remove_dir(&tmp_dir);

    assert_eq!(reloaded.apps, original.apps);
    assert_eq!(reloaded.policy.allowed_apps, original.policy.allowed_apps);
    assert_eq!(reloaded.policy.rules, original.policy.rules);
    assert_eq!(reloaded.disabled, original.disabled);
}

#[test]
fn real_simplewall_env_services_uwp_local_ports_and_system_rules_import_and_roundtrip() {
    let xml = r#"<root version="6" type="3">
  <apps>
    <item path="System" is_enabled="true"/>
    <item path="Dnscache" is_enabled="true"/>
    <item path="Netbird" is_enabled="true"/>
    <item path="S-1-15-2-1111111111-2222222222-3333333333-4444444444-5555555555-6666666666-7777777777" is_enabled="true"/>
    <item path="%SystemRoot%\system32\svchost.exe" is_enabled="true"/>
    <item path="%ProgramFiles%\App\app.exe" is_enabled="true"/>
    <item path="%ProgramFiles% (x86)\Legacy\tool.exe"/>
    <item path="%ALLUSERSPROFILE%\Vendor\svc.exe" is_enabled="true"/>
  </apps>
  <rules_custom>
    <item name="MultiApp" rule="192.168.1.10;192.168.1.11:443" apps="Netbird|%ProgramFiles%\App\app.exe|System" is_enabled="true"/>
    <item name="LocalProxy" rule_local="10808;10809" dir="2" is_enabled="true"/>
    <item name="BlockedList" rule="104.18.24.250;104.18.25.250:443" apps="%ProgramFiles% (x86)\Legacy\tool.exe" is_block="true" is_enabled="true"/>
    <item name="DisabledBlock" rule="10.0.0.1" is_block="true"/>
  </rules_custom>
  <rules_config>
    <item name="ICMPv4" is_enabled="true"/>
    <item name="SMB [inbound]" is_enabled="true"/>
    <item name="RDP [outbound]" is_enabled="true"/>
    <item name="LLMNR"/>
  </rules_config>
</root>"#;

    let profile = parse(xml.as_bytes()).unwrap();
    assert!(profile.apps.iter().any(|a| a == "System"));
    assert!(
        profile
            .policy
            .allowed_services
            .iter()
            .any(|s| s == "Dnscache")
    );
    assert!(
        profile
            .policy
            .allowed_services
            .iter()
            .any(|s| s == "Netbird")
    );
    assert_eq!(profile.policy.allowed_packages.len(), 1);
    assert!(
        profile
            .apps
            .iter()
            .any(|a| a.ends_with("\\Legacy\\tool.exe"))
    );

    // 3 enabled custom + 3 enabled system rules = 6 active; 1 disabled custom + 1 disabled system = 2 disabled.
    assert_eq!(profile.policy.rules.len(), 6);
    assert_eq!(profile.disabled.len(), 2);

    let local_proxy = profile
        .policy
        .rules
        .iter()
        .find(|r| r.name == "LocalProxy")
        .unwrap();
    assert_eq!(local_proxy.local.len(), 2);

    // Export XML and re-parse must succeed cleanly.
    let exported = export_xml(&profile);
    let reparsed = parse(exported.as_bytes()).unwrap();
    assert_eq!(reparsed.policy.rules.len(), profile.policy.rules.len());
    assert_eq!(reparsed.disabled.len(), profile.disabled.len());
}

#[test]
fn export_preserves_rule_constraints_and_network_policy() {
    use rivet_policy::{NetworkProfile, NetworkZone};
    let mut profile = parse(include_bytes!("../../../fixtures/desktop.xml")).unwrap();
    let p = &mut profile.policy;
    p.network_profile = NetworkProfile::VpnOnly;
    p.block_inbound = false;
    p.allow_loopback = true;
    p.allowed_services.push("Dnscache".into());
    p.allowed_packages.push("S-1-15-2-123".into());
    let r = &mut p.rules[0];
    r.zone = Some(NetworkZone::Lan);
    r.expires_at = Some(2050000000);
    r.interface_luid = Some(123);
    r.service = Some("Dnscache".into());
    profile.disabled[0].zone = Some(NetworkZone::LinkLocal);
    let xml = export_xml(&profile);
    let restored = parse(xml.as_bytes()).unwrap();
    assert_eq!(restored.policy.rules, profile.policy.rules);
    assert_eq!(restored.disabled, profile.disabled);
    assert_eq!(restored.policy.network_profile, NetworkProfile::VpnOnly);
    assert!(!restored.policy.block_inbound && restored.policy.allow_loopback);
    assert_eq!(
        restored.policy.allowed_services,
        profile.policy.allowed_services
    );
    assert_eq!(
        restored.policy.allowed_packages,
        profile.policy.allowed_packages
    );
    assert!(parse(xml.replace("Lan", "UnknownZone").as_bytes()).is_err());
}

#[test]
fn v5_separators_services_and_drive_roots_preserve_scope() {
    let xml=br#"<root version="5" type="3">
    <apps><item path="Example Center" is_enabled="true"/><item path="C:\" is_enabled="true"/></apps>
    <rules_custom><item name="scoped" rule="443;" rule_local="8080;" apps="C:\app.exe|C:\|" is_enabled="true"/></rules_custom>
    <rules_config><item name="HTTP" apps="C:\app.exe|" is_enabled="true"/><item name="ICMPv4" apps="C:\app.exe|"/><item name="SSH"/><item name="FTP"/><item name="Telnet"/></rules_config>
    </root>"#;
    let p = parse(xml).unwrap();
    assert_eq!(p.policy.allowed_services, ["Example Center"]);
    assert!(p.policy.allowed_apps.is_empty());
    assert_eq!(p.policy.rules.len(), 2);
    assert_eq!(p.disabled.len(), 4);
    for rule in p.policy.rules.iter().chain(&p.disabled[..1]) {
        assert_eq!(rule.apps, [r"C:\app.exe"]);
    }
    assert_eq!(p.policy.rules[0].local.len(), 1);
    assert_eq!(p.policy.rules[1].remote.len(), 6);
    for invalid in ["", "|", r"C:\|", r"C:\a.exe||C:\b.exe"] {
        let s = format!(
            r#"<root version="5" type="3"><rules_config><item name="HTTP" apps="{invalid}"/></rules_config></root>"#
        );
        assert!(parse(s.as_bytes()).is_err());
    }
}

#[test]
fn system_rules_keep_printer_service_and_inbound_local_port() {
    let p=parse(br#"<root version="5" type="3"><rules_config><item name="Printer Service" is_enabled="true"/><item name="SMB [inbound]" is_enabled="true"/></rules_config></root>"#).unwrap();
    assert_eq!(p.policy.rules[0].apps, ["Spooler"]);
    assert_eq!(p.policy.rules[1].local, ["445".parse().unwrap()]);
}
