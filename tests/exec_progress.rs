#![cfg(unix)]

use std::process::Command;

#[test]
fn progress_never_carries_secret_metadata_or_values() {
    for ok in [true, false] {
        let home = tempfile::tempdir().unwrap();
        let provider = if ok { "plain" } else { "missing" };
        std::fs::write(
            home.path().join("fnox.toml"),
            format!(
                r#"root = true
[providers.plain]
type = "plain"
[secrets]
PRIVATE_KEY = {{ provider = "{provider}", value = "private-marker", if_missing = "error" }}
"#
            ),
        )
        .unwrap();
        let result = Command::new("sh")
            .args(["-c",r#"exec 9>&1; exec "$0" exec -- sh -c 'test "$PRIVATE_KEY" = private-marker' >/dev/null"#])
            .arg(env!("CARGO_BIN_EXE_fnox"))
            .current_dir(home.path())
            .env_clear()
            .env("PATH",std::env::var_os("PATH").unwrap())
            .env("HOME",home.path())
            .env("CLX_PROTOCOL_VERSION","1")
            .env("CLX_PROGRESS_FD","9")
            .env("CLX_PARENT_ID","task")
            .output().unwrap();
        assert_eq!(result.status.success(), ok, "{result:?}");
        let text = String::from_utf8(result.stdout).unwrap();
        let events = text
            .lines()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["parent"], "task");
        assert_eq!(events[0]["label"], "fnox · resolve secrets");
        assert_eq!(events[0]["id"], events[1]["id"]);
        assert_eq!(events[1]["outcome"], if ok { "success" } else { "failure" });
        for private in ["PRIVATE_KEY", "private-marker", provider] {
            assert!(!text.contains(private));
        }
    }
}

#[test]
fn disconnected_and_full_hosts_cannot_prevent_exec() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    for disconnected in [true, false] {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let mut reader = Some(reader);
        if disconnected {
            drop(reader.take());
        } else {
            let fd = writer.as_raw_fd();
            // SAFETY: the test owns both ends and restores blocking mode before spawning.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            while writer.write_all(&[0u8; 512]).is_ok() {}
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags) }, 0);
        }
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("fnox.toml"), "root = true\n").unwrap();
        let mut child=Command::new("sh")
            .args(["-c",r#"exec 9>&1; exec "$0" exec -- sh -c 'touch started; kill -PIPE $$; exit 42' >/dev/null"#])
            .arg(env!("CARGO_BIN_EXE_fnox"))
            .current_dir(home.path())
            .env_clear()
            .env("PATH",std::env::var_os("PATH").unwrap())
            .env("HOME",home.path())
            .env("CLX_PROTOCOL_VERSION","1")
            .env("CLX_PROGRESS_FD","9")
            .stdout(writer)
            .spawn().unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("exec blocked behind the progress host");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        drop(reader);
        assert_eq!(status.code(), Some(128 + libc::SIGPIPE));
        assert!(home.path().join("started").exists());
    }
}
