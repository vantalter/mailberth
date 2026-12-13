use std::{
    fs,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_minimaild");
struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn invoke(config: &Path, args: &[&str], code: i32, input: Option<&str>) -> String {
    let mut child = Command::new(BIN)
        .arg("--config")
        .arg(config)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(password) = input {
        writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    if let Some(secret) = input {
        assert!(!stdout.contains(secret) && !stderr.contains(secret));
    }
    stdout
}

#[test]
#[ignore = "requires permission to bind a filesystem Unix socket, required in CI"]
fn cli_admin_and_backup_round_trip() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("config.toml");
    let socket = root.join("admin.sock");
    let sample = include_str!("../config/example.toml")
        .replace("/var/lib/minimaild", root.join("data").to_str().unwrap())
        .replace("/run/minimaild/admin.sock", socket.to_str().unwrap());
    fs::write(&config, &sample).unwrap();
    let run = |args: &[&str], code| invoke(&config, args, code, None);
    run(&["init"], 0);
    run(&["init"], 4);
    run(&["check-config"], 0);
    let mut daemon = Daemon(
        Command::new(BIN)
            .arg("serve")
            .arg("--config")
            .arg(&config)
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while !socket.exists() {
        assert!(daemon.0.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        socket.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    UnixStream::connect(&socket)
        .unwrap()
        .write_all(&u32::MAX.to_be_bytes())
        .unwrap();
    let status: serde_json::Value = serde_json::from_str(&run(&["status", "--json"], 0)).unwrap();
    assert_eq!(status["schema"], 3);
    assert!(run(&["queue", "list"], 0).contains("\"jobs\""));
    run(&["domain", "add", "ONE.test", "--relay", "missing"], 2);
    run(&["domain", "add", "ONE.test", "--relay", "lab"], 0);
    assert_eq!(run(&["domain", "list"], 0), "one.test\tenabled\n");
    invoke(
        &config,
        &["user", "add", "a@one.test", "--password-stdin"],
        0,
        Some("synthetic-test-secret"),
    );
    run(
        &[
            "alias",
            "add",
            "info@one.test",
            "a@one.test",
            "--allow-send",
        ],
        0,
    );
    run(&["alias", "add", "info@one.test", "a@one.test"], 4);
    run(&["user", "disable", "absent@one.test"], 3);
    assert_eq!(run(&["user", "list"], 0), "a@one.test\tenabled\n");
    assert!(run(&["doctor"], 0).contains("database checks passed"));
    run(&["queue", "resolve-uncertain", "1", "--discard"], 2);
    let snapshot = root.join("snapshot");
    let input = snapshot.to_str().unwrap();
    run(&["backup", "create", "--output", input], 0);
    run(&["backup", "verify", input], 0);
    run(&["user", "disable", "a@one.test"], 0);
    assert_eq!(run(&["user", "list"], 0), "a@one.test\tdisabled\n");
    let restore = ["restore", "--input", input, "--offline", "--confirm"];
    run(&restore, 4);
    assert!(
        Command::new("kill")
            .args(["-TERM", &daemon.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(35);
    loop {
        if let Some(status) = daemon.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!socket.exists());
    drop(daemon);
    run(&restore[..4], 2);
    run(&restore, 0);
    run(&["check-config"], 0);
    fs::write(&config, format!("{sample}\nsecret='do-not-echo'\n")).unwrap();
    run(&["check-config"], 2);
}

#[test]
fn offline_cli_guards() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("config.toml");
    let sample = include_str!("../config/example.toml")
        .replace("/var/lib/minimaild", root.join("data").to_str().unwrap())
        .replace(
            "/run/minimaild/admin.sock",
            root.join("a.sock").to_str().unwrap(),
        );
    fs::write(&config, &sample).unwrap();
    let run = |args: &[&str], code| invoke(&config, args, code, None);
    run(&["init"], 0);
    run(&["init"], 4);
    run(&["check-config"], 0);
    assert!(run(&["doctor"], 0).contains("database checks passed"));
    run(&["queue", "resolve-uncertain", "1", "--discard"], 2);
    let snapshot = root.join("snapshot");
    let input = snapshot.to_str().unwrap();
    run(&["backup", "create", "--output", input], 0);
    run(&["backup", "verify", input], 0);
    run(&["restore", "--input", input, "--offline"], 2);
    run(&["restore", "--input", input, "--offline", "--confirm"], 0);
    run(&["check-config"], 0);
    let invalid = Command::new(BIN)
        .args(["user", "add", "a@one.test", "secret-value"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(
        !String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("secret-value")
    );
    fs::write(&config, format!("{sample}\nsecret='do-not-echo'\n")).unwrap();
    run(&["check-config"], 2);
}
