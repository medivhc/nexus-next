#![cfg(target_os = "linux")]

use nexus_testkit::{run_real, World};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::{symlink, PermissionsExt}, path::Path};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
};

fn write_sources(path: &Path, sources: Value) {
    fs::write(path, serde_json::to_vec(&sources).unwrap()).unwrap();
}

async fn content(w: &World, pin: &str, path: &str) -> String {
    let list = w.cli_ok("laptop", &["drive", "ls", path, "--at", pin]).await;
    list["entries"][0]["content"].as_str().unwrap().to_owned()
}

#[test]
fn pinned_directory_delivery() {
    run_real(&["laptop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out");
        let output = dest.to_str().unwrap();
        let sources = dir.path().join("sources.json");
        let source_file = sources.to_str().unwrap();

        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_ok("laptop", &["drive", "mkdir", "work:/empty"]).await;
        for (path, body) in [("work:/nested/keep.txt", b"keep".as_slice()), ("work:/change", b"old")] {
            assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", path, "--exec"], body).await.code, 0);
        }
        let v1 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v1"]).await;
        let pin1 = v1["commit"].as_str().unwrap();
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/change", "--exec"], b"new").await.code, 0);
        let v2 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v2"]).await;
        let pin2 = v2["commit"].as_str().unwrap();
        assert_ne!(pin1, pin2);
        // Uncommitted writes must not leak into either delivery.
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/change"], b"draft").await.code, 0);

        let keep = content(&w, pin1, "work:/nested/keep.txt").await;
        let old = content(&w, pin1, "work:/change").await;
        let new = content(&w, pin2, "work:/change").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let (tx, mut requests) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let name = line.split_whitespace().nth(1).unwrap().to_owned();
                while !line.is_empty() && line != "\r\n" {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                }
                let bytes: &[u8] = match name.as_str() {
                    "/keep" => b"keep",
                    "/old" => b"old",
                    "/bad" => b"bad",
                    _ => b"unexpected",
                };
                tx.send(name).unwrap();
                let mut stream = stream.into_inner();
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).as_bytes()).await.unwrap();
                stream.write_all(bytes).await.unwrap();
            }
        });
        let http = |route: &str, hash: &str| json!({"kind": "http", "locator": format!("http://{endpoint}/{route}"), "content": hash});
        write_sources(&sources, json!({
            "nested/keep.txt": [http("keep", &keep)],
            "change": [http("old", &old)],
        }));
        let first = w.cli_ok("laptop", &["drive", "deliver", "work:/", output, "--at", pin1, "--sources", source_file]).await;
        assert_eq!(first["transferred"], json!(["change", "nested/keep.txt"]));
        assert_eq!(first["reused"], json!([]));
        assert_eq!(first["transferred_bytes"], 7);
        assert_eq!(requests.try_recv().unwrap(), "/old");
        assert_eq!(requests.try_recv().unwrap(), "/keep");
        assert!(requests.try_recv().is_err());
        assert_eq!(fs::read(dest.join("change")).unwrap(), b"old");
        assert_eq!(fs::read(dest.join("nested/keep.txt")).unwrap(), b"keep");
        assert!(dest.join("empty").is_dir());
        assert_ne!(fs::metadata(dest.join("change")).unwrap().permissions().mode() & 0o111, 0);

        // Wrong-identity sources must not be contacted; wrong bytes from a matching
        // source must be rejected, with the explicitly pinned Workspace source used next.
        write_sources(&sources, json!({
            "nested/keep.txt": [http("keep", &keep)],
            "change": [http("not-eligible", &old), http("bad", &new),
                {"kind": "workspace", "locator": format!("work:/change@{pin2}"), "content": &new},
                http("must-not-reach", &new)],
        }));
        let second = w.cli_ok("laptop", &["drive", "deliver", "work:/", output, "--at", pin2, "--from", pin1, "--sources", source_file]).await;
        assert_eq!(second["transferred"], json!(["change"]));
        assert_eq!(second["reused"], json!(["nested/keep.txt"]));
        assert_eq!(second["transferred_bytes"], 3);
        assert_eq!(requests.try_recv().unwrap(), "/bad");
        assert!(requests.try_recv().is_err(), "neither unchanged nor ineligible file was requested");
        assert_eq!(fs::read(dest.join("change")).unwrap(), b"new");
        assert_eq!(fs::read(dest.join("nested/keep.txt")).unwrap(), b"keep");
        assert!(dest.join("empty").is_dir());
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 3);

        // Do not overwrite a locally edited file or follow a symlink at the destination.
        fs::write(dest.join("change"), b"edit").unwrap();
        let retry = w.cli("laptop", &["drive", "deliver", "work:/", output, "--at", pin1, "--from", pin2]).await;
        assert_ne!(retry.code, 0);
        assert_eq!(fs::read(dest.join("change")).unwrap(), b"edit");
        let link = dir.path().join("link");
        symlink(&dest, &link).unwrap();
        let retry = w.cli("laptop", &["drive", "deliver", "work:/", link.to_str().unwrap(), "--at", pin1]).await;
        assert_ne!(retry.code, 0);
        let retry = w.cli("laptop", &["drive", "deliver", "work:/../", output, "--at", pin1]).await;
        assert_ne!(retry.code, 0);

        write_sources(&sources, json!({"../outside": [http("not-eligible", &new)]}));
        let unused = dir.path().join("unused");
        let retry = w.cli("laptop", &["drive", "deliver", "work:/", unused.to_str().unwrap(), "--at", pin2, "--sources", source_file]).await;
        assert_ne!(retry.code, 0);
        assert!(!unused.exists());
        assert!(requests.try_recv().is_err());

        assert_eq!(w.cli("laptop", &["drive", "cat", "work:/change"]).await.stdout, "draft");
        server.abort();
    });
}

// covers: R270
#[test]
fn private_android_download_core() {
    run_real(&["laptop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        let dir = tempfile::tempdir().unwrap();
        let data = w.data_dir("laptop");
        let ctl = nexus_cli::UnixCtl::new(&data, None);
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_ok("laptop", &["drive", "mkdir", "work:/empty"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/nested/payload"], b"old").await.code, 0);
        let old = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "old"]).await;
        let pin = old["commit"].as_str().unwrap();
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/nested/payload"], b"dirty").await.code, 0);
        macro_rules! run { ($job:literal, $path:literal) => { nexus_cli::drive::download_private(&ctl, dir.path(), $job, $path, pin) }; }
        let file = run!("file-1", "work:/nested/payload").await;
        assert_eq!(file["ok"], true, "{file}");
        let content = dir.path().join("downloads/file-1/content/payload");
        assert_eq!(fs::read(&content).unwrap(), b"old");
        assert_eq!(fs::metadata(&content).unwrap().permissions().mode() & 0o777, 0o600);
        let tree = run!("tree-1", "work:/").await;
        assert_eq!(tree["ok"], true, "{tree}");
        assert_eq!(fs::read(dir.path().join("downloads/tree-1/content/nested/payload")).unwrap(), b"old");
        assert!(dir.path().join("downloads/tree-1/content/empty").is_dir());
        assert_eq!(run!("file-1", "work:/").await["ok"], false);
        assert_eq!(fs::read(&content).unwrap(), b"old");
        assert_eq!(run!("../escape", "work:/").await["ok"], false);
        assert_eq!(run!("bad", "work:/missing").await["ok"], false);
        assert!(!dir.path().join("downloads/bad/content").exists());
    });
}
