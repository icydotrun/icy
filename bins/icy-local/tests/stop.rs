//! What `icy up` leaves behind when it stops.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};

use icy_store_sqlite::SqliteStore;

/// The owner may copy `icy.db` after stopping icy, so it must be complete, even if another program has
/// it open.
#[tokio::test]
async fn a_stopped_icy_leaves_a_complete_database_file() {
    let dir = tempfile::tempdir().expect("dir");
    let icy = || {
        let mut icy = Command::new(env!("CARGO_BIN_EXE_icy"));
        icy.current_dir(dir.path()).env_remove("ICY_ADMIN_TOKEN");
        icy
    };
    let made = icy()
        .args(["init", "--path", "icy.toml", "--db", "icy.db"])
        .output()
        .expect("init");
    assert!(made.status.success(), "{made:?}");
    let free = TcpListener::bind("127.0.0.1:0").expect("port");
    let address = free.local_addr().expect("address").to_string();
    drop(free);
    let path = dir.path().join("icy.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    assert!(config.contains("127.0.0.1:8737"));
    std::fs::write(&path, config.replace("127.0.0.1:8737", &address)).expect("config");

    let mut up = icy()
        .args(["up", "--key-dir", "home"])
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("up");
    let output = BufReader::new(up.stderr.take().expect("output"));
    let mut lines = output.lines().map_while(Result::ok);
    assert!(
        lines.any(|line| line.contains("listening")),
        "never started"
    );

    let db = dir.path().join("icy.db");
    let reader = SqliteStore::open_readonly(&db).await.expect("reader");
    let signed = reader.last_receipt().await.expect("read");
    assert!(signed.is_some());
    let stop = Command::new("kill").arg(up.id().to_string()).status();
    assert!(stop.expect("kill").success());
    // Reads on, so that icy never waits for a full pipe.
    lines.for_each(drop);
    assert!(up.wait().expect("wait").success());

    let copy = dir.path().join("copy.db");
    std::fs::copy(&db, &copy).expect("copy");
    let copied = SqliteStore::open_readonly(&copy).await.expect("copied");
    let newest = copied.last_receipt().await.expect("read");
    assert_eq!(newest, reader.last_receipt().await.expect("read"));
    reader.close().await;
}
