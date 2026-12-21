use std::process::{Command, Output};
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rivet-cli"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn validate_cli_exit_and_direction() {
    for (flag, expected) in [(false, "ALLOW"), (true, "BLOCK")] {
        let mut args = vec![
            "explain",
            "../../fixtures/demo.xml",
            "--app",
            r"C:\Demo\Client.exe",
            "--remote",
            "192.168.1.10:443",
        ];
        if flag {
            args.push("--inbound")
        }
        let out = run(&args);
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains(expected));
    }
}
#[test]
fn failure_never_prints_a_verdict() {
    let out = run(&[
        "explain",
        "../../fixtures/missing.xml",
        "--app",
        "client",
        "--remote",
        "192.168.1.10:80",
    ]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}
#[test]
fn empty_profile_is_supported() {
    let out = run(&["inspect", "../../fixtures/empty.xml"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Приложений: 0"))
}

#[test]
fn plan_compiles_demo_profile_without_touching_wfp() {
    let out = run(&["plan", "../../fixtures/demo.xml", "--verbose"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("План WFP (сухой прогон)"));
    assert!(stdout.contains("ALE_AUTH_CONNECT_V4"));
    assert!(stdout.contains("Запрет по умолчанию"));
}

#[test]
fn service_subcommands_validate_arguments_and_fail_cleanly_on_missing_pipe() {
    let help = run(&["--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    for cmd in [
        "service-status",
        "service-allow",
        "service-block",
        "service-timer",
        "service-rules",
        "service-log",
        "service-rollback",
        "service-clean-wfp",
    ] {
        assert!(text.contains(cmd), "missing subcommand {cmd}");
    }
    let missing = run(&[
        "service-rules",
        "--pipe",
        r"\\.\pipe\rivetwall-nonexistent-test-pipe",
    ]);
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
    assert!(!missing.stderr.is_empty());
}
