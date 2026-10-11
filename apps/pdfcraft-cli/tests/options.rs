//! Every command rejects misspelled long options before opening or writing a file.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_pdfcraft-cli");

#[test]
fn non_edit_commands_reject_unknown_options_before_io() {
    for args in [
        vec!["info", "missing.pdf", "--passwrod", "secret"],
        vec!["text", "missing.pdf", "--pgae", "1"],
        vec!["combine", "a.pdf", "b.pdf", "--ot", "out.pdf"],
        vec!["extract", "missing.pdf", "--pgaes", "1", "--out", "out.pdf"],
        vec!["split", "missing.pdf", "--ever", "2"],
        vec!["render", "missing.pdf", "--dppi", "96", "--out", "out.png"],
        vec!["check-one", "missing.pdf", "--edti"],
        vec!["check", "missing.pdf", "--timout", "2"],
        vec!["run", "doc_open", "--roto", "/tmp"],
        vec!["ui", "--contro", "control.json", "state"],
    ] {
        let unknown = args.iter().find(|arg| arg.starts_with("--")).expect("test option");
        let out = Command::new(BIN).args(&args).output().expect("run cli");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        assert!(stderr.contains("unknown option") && stderr.contains(unknown), "{args:?}: {stderr}");
    }
}

/// `sign_check_revocation` goes online only with `--allow-online-revocation`, a switch that takes
/// no value (the tool name after it is still the tool name).
#[test]
fn online_revocation_checks_are_off_unless_allowed() {
    let dir = std::env::temp_dir().join(format!("pdfcraft-cli-online-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pdf = format!("{}/../../crates/sign/tests/data/openssl-signed.pdf", env!("CARGO_MANIFEST_DIR"));
    let script = dir.join("steps.json");
    let steps = |args: &str| format!(r#"[{{"tool": "doc_open", "args": {{"path": {pdf:?}}}}}, {{"tool": "sign_check_revocation", "args": {args}}}]"#);
    std::fs::write(&script, steps(r#"{"doc": 1}"#)).unwrap();
    let out = Command::new(BIN).args(["run", "--script", script.to_str().unwrap()]).output().expect("run cli");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("--allow-online-revocation"), "{stderr}");
    // Allowed: a self-signed signer has nothing to ask, so nothing is contacted either way.
    let out = Command::new(BIN).args(["run", "--allow-online-revocation", "--script", script.to_str().unwrap()]).output().expect("run cli");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("Revocation checked online at") && stdout.contains("\"contacted\": []"), "{stdout}");
    // The switch takes no value: the tool name after it is still read.
    let out = Command::new(BIN).args(["run", "--allow-online-revocation", "doc_list"]).output().expect("run cli");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}
