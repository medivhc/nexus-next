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


#[test]
fn bounded_parallel_http_directory_delivery_and_failed_fallback_is_atomic() {
    use nexus_cli::{Captured, Ctl};
    use nexus_runtime::CtlClient;
    use nexus_wire::{CtlRequest, DriveRequest};
    use std::{io, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Duration};
    use tokio::sync::{Barrier, oneshot};

    struct FaultCtl<'a> {
        inner: &'a nexus_cli::UnixCtl,
        blocked: AtomicUsize,
    }
    impl Ctl for FaultCtl<'_> {
        async fn open(&self, req: CtlRequest) -> io::Result<CtlClient> {
            if let CtlRequest::Drive(DriveRequest::Cat { path, .. }) = &req {
                if path == "work:/c" {
                    self.blocked.fetch_add(1, Ordering::SeqCst);
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, "injected CAS failure"));
                }
            }
            self.inner.open(req).await
        }
    }

    async fn serve(body: Vec<u8>, corrupt_c: bool)
        -> (std::net::SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<(Vec<String>, usize)>)
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let body = Arc::new(body);
            let gate = Arc::new(Barrier::new(2));
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let mut handlers = tokio::task::JoinSet::new();
            let mut count = 0;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.unwrap();
                        let index = count;
                        count += 1;
                        assert!(count <= 3, "unexpected extra HTTP request");
                        let (body, gate, active, peak) =
                            (Arc::clone(&body), Arc::clone(&gate), Arc::clone(&active), Arc::clone(&peak));
                        handlers.spawn(async move {
                            let mut stream = BufReader::new(stream);
                            let mut line = String::new();
                            stream.read_line(&mut line).await.unwrap();
                            let route = line.split_whitespace().nth(1).unwrap().to_owned();
                            while !line.is_empty() && line != "\r\n" {
                                line.clear();
                                stream.read_line(&mut line).await.unwrap();
                            }
                            let n = active.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(n, Ordering::SeqCst);
                            if index < 2 {
                                // Both first requests must reach the server before either
                                // gets a body. Keep the observation window long enough to
                                // catch a forbidden third 512 KiB request in a 1 MiB batch.
                                tokio::time::timeout(Duration::from_secs(5), gate.wait()).await.unwrap();
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                            active.fetch_sub(1, Ordering::SeqCst);
                            let mut bytes = (*body).clone();
                            if corrupt_c && route == "/c" { bytes[0] ^= 1; }
                            let mut stream = stream.into_inner();
                            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).as_bytes()).await.unwrap();
                            stream.write_all(&bytes).await.unwrap();
                            route
                        });
                    }
                }
            }
            let mut routes = Vec::new();
            while let Some(r) = handlers.join_next().await { routes.push(r.unwrap()); }
            routes.sort();
            (routes, peak.load(Ordering::SeqCst))
        });
        (endpoint, stop_tx, task)
    }

    run_real(&["laptop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out");
        let fail_dest = dir.path().join("failed");
        let sources = dir.path().join("sources.json");
        let out = dest.to_str().unwrap();
        let fail_out = fail_dest.to_str().unwrap();
        let src = sources.to_str().unwrap();
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        w.cli_ok("laptop", &["drive", "mkdir", "work:/empty"]).await;
        for path in ["work:/a", "work:/b", "work:/c", "work:/d"] {
            assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", path, "--exec"], b"old").await.code, 0);
        }
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/keep"], b"keep").await.code, 0);
        let v1 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v1"]).await;
        let pin1 = v1["commit"].as_str().unwrap();
        for target in [out, fail_out] {
            w.cli_ok("laptop", &["drive", "deliver", "work:/", target, "--at", pin1]).await;
        }
        let body = nexus_testkit::pseudo_random(512 * 1024, 73);
        for path in ["work:/a", "work:/b", "work:/c", "work:/d"] {
            assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", path, "--exec"], &body).await.code, 0);
        }
        let v2 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v2"]).await;
        let pin2 = v2["commit"].as_str().unwrap();
        let old = content(&w, pin1, "work:/a").await;
        let new = content(&w, pin2, "work:/a").await;
        let before = w.cli_ok("laptop", &["drive", "log", "work"]).await;
        for (target, extra) in [
            (dir.path().join("missing-budget"), vec!["--jobs", "3"]),
            (dir.path().join("hedge-mix"), vec!["--jobs", "3", "--parallel-body-budget-mib", "1", "--race"]),
        ] {
            let mut args = vec!["drive", "deliver", "work:/", target.to_str().unwrap(), "--at", pin2];
            args.extend(extra);
            assert_ne!(w.cli("laptop", &args).await.code, 0);
            assert!(!target.exists());
        }

        for (corrupt, target) in [(false, out), (true, fail_out)] {
            let (endpoint, stop, task) = serve(body.clone(), corrupt).await;
            let http = |route: &str, hash: &str| json!({"kind": "http", "locator": format!("http://{endpoint}/{route}"), "content":hash});
            write_sources(&sources, json!({
                "a": [http("wrong-identity", &old), http("a", &new)],
                "b": [http("b", &new)],
                "c": [http("c", &new)],
                "d": [{"kind":"workspace","locator":format!("work:/d@{pin2}"),"content":&new}, http("must-not-reach", &new)]
            }));
            let args = ["drive", "deliver", "work:/", target, "--at", pin2, "--from", pin1,
                "--sources", src, "--jobs", "3", "--parallel-body-budget-mib", "1", "--json"];
            if corrupt {
                let inner = nexus_cli::UnixCtl::new(&w.data_dir("laptop"), None);
                let ctl = FaultCtl { inner: &inner, blocked: AtomicUsize::new(0) };
                let mut sink = Captured::default();
                let cli = nexus_cli::parse(args, &mut sink).unwrap();
                let mut stdin = tokio::io::empty();
                assert_ne!(nexus_cli::run_client(&cli.cmd, &ctl, &mut stdin, &mut sink).await, 0);
                assert_eq!(ctl.blocked.load(Ordering::SeqCst), 1);
                assert!(String::from_utf8_lossy(&sink.stderr).contains("integrity"));
                for name in ["a", "b", "c", "d"] {
                    assert_eq!(fs::read(fail_dest.join(name)).unwrap(), b"old");
                }
                assert!(fail_dest.join("empty").is_dir());
                assert_eq!(fs::read(fail_dest.join("keep")).unwrap(), b"keep");
            } else {
                let report = w.cli_ok("laptop", &args[..args.len()-1]).await;
                assert_eq!(report["snapshot"], pin2);
                assert_eq!(report["transferred"], json!(["a","b","c","d"]));
                assert_eq!(report["reused"], json!(["keep"]));
                assert_eq!(report["transferred_bytes"], 4 * body.len());
                for name in ["a", "b", "c", "d"] {
                    assert_eq!(fs::read(dest.join(name)).unwrap(), body);
                    assert_ne!(fs::metadata(dest.join(name)).unwrap().permissions().mode() & 0o111, 0);
                }
                assert!(dest.join("empty").is_dir());
                assert_eq!(fs::read(dest.join("keep")).unwrap(), b"keep");
            }
            stop.send(()).unwrap();
            let (routes, peak) = task.await.unwrap();
            assert_eq!(routes, ["a", "b", "c"].map(|s| format!("/{s}")));
            assert_eq!(peak, 2, "two concurrently pending HTTP bodies; third must not enter first batch");
        }
        assert_eq!(w.cli_ok("laptop", &["drive", "log", "work"]).await, before);
        assert!(!fs::read_dir(dir.path()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".nexus-deliver-")));
    });
}

#[test]
fn renamed_directory_content_reuses_verified_baseline_across_nodes() {
    run_real(&["laptop", "anchor", "desktop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out");
        let output = dest.to_str().unwrap();
        let sources = dir.path().join("sources.json");
        let source_file = sources.to_str().unwrap();
        let body = nexus_testkit::pseudo_random(256 * 1024, 73);
        w.network("laptop", &["anchor", "desktop"]).await;
        w.cli_ok("anchor", &["drive", "serve", "on"]).await;
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/old", "--exec"], &body).await.code, 0);
        let pin1 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v1"]).await["commit"].as_str().unwrap().to_owned();
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["head"], pin1);
        let hash = content(&w, &pin1, "work:/old").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let (tx, mut requests) = mpsc::unbounded_channel();
        let http_body = body.clone();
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
                tx.send(name).unwrap();
                let mut stream = stream.into_inner();
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", http_body.len()).as_bytes()).await.unwrap();
                stream.write_all(&http_body).await.unwrap();
            }
        });
        let http = |route: &str| json!({"kind":"http", "locator":format!("http://{endpoint}/{route}"), "content": &hash});
        write_sources(&sources, json!({"old": [http("old")]}));
        let first = w.cli_ok("desktop", &["drive", "deliver", "work:/", output, "--at", &pin1, "--sources", source_file]).await;
        assert_eq!(first["transferred_bytes"], body.len() as u64);
        assert_eq!(requests.try_recv().unwrap(), "/old");
        assert_eq!(fs::read(dest.join("old")).unwrap(), body);
        assert_ne!(fs::metadata(dest.join("old")).unwrap().permissions().mode() & 0o111, 0);

        w.cli_ok("laptop", &["drive", "mv", "work:/old", "work:/moved"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/copy"], &body).await.code, 0);
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/changed"], b"new").await.code, 0);
        let pin2 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v2"]).await["commit"].as_str().unwrap().to_owned();
        assert_eq!(w.cli_ok("desktop", &["drive", "sync", "work"]).await["head"], pin2);
        assert_eq!(content(&w, &pin2, "work:/moved").await, hash);
        assert_eq!(content(&w, &pin2, "work:/copy").await, hash);
        write_sources(&sources, json!({"moved": [http("unexpected-moved")], "copy": [http("unexpected-copy")]}));
        let before = w.cli_ok("desktop", &["drive", "where", "work:/"]).await["local_bytes"].as_u64().unwrap();
        let second = w.cli_ok("desktop", &["drive", "deliver", "work:/", output, "--at", &pin2, "--from", &pin1, "--sources", source_file]).await;
        assert_eq!(second["transferred"], json!(["changed"]));
        assert_eq!(second["transferred_bytes"], 3);
        assert_eq!(second["reused"], json!(["copy", "moved"]));
        assert!(requests.try_recv().is_err());
        assert!(!dest.join("old").exists());
        assert_eq!(fs::read(dest.join("moved")).unwrap(), body);
        assert_eq!(fs::read(dest.join("copy")).unwrap(), body);
        assert_eq!(fs::read(dest.join("changed")).unwrap(), b"new");
        assert_ne!(fs::metadata(dest.join("moved")).unwrap().permissions().mode() & 0o111, 0);
        assert_eq!(fs::metadata(dest.join("copy")).unwrap().permissions().mode() & 0o111, 0);
        let after = w.cli_ok("desktop", &["drive", "where", "work:/"]).await["local_bytes"].as_u64().unwrap();
        assert_eq!(after - before, 3, "only changed content should enter receiver CAS");
        fs::write(dest.join("copy"), b"local edit").unwrap();
        let retry = w.cli("desktop", &["drive", "deliver", "work:/", output, "--at", &pin2, "--from", &pin2]).await;
        assert_ne!(retry.code, 0);
        assert_eq!(fs::read(dest.join("copy")).unwrap(), b"local edit");
        server.abort();
    });
}

// covers: R272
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

#[test]
fn opt_in_http_race_cancels_loser_and_rejects_bad_content() {
    run_real(&["laptop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        use tokio::io::AsyncReadExt;
        use std::{sync::Arc, time::Duration};
        use tokio::sync::Notify;
        let dir = tempfile::tempdir().unwrap();
        let sources = dir.path().join("sources.json");
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/file"], b"new").await.code, 0);
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/z-tail"], b"new").await.code, 0);
        let v = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "race"]).await;
        let pin = v["commit"].as_str().unwrap();
        let hash = content(&w, pin, "work:/file").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let slow_seen = Arc::new(Notify::new());
        let bad_seen = Arc::new(Notify::new());
        let close_seen = Arc::new(Notify::new());
        let (requests_tx, mut requests) = mpsc::unbounded_channel();
        let (closed_tx, mut closed) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let slow_seen = slow_seen.clone();
                let bad_seen = bad_seen.clone();
                let close_seen = close_seen.clone();
                let requests_tx = requests_tx.clone();
                let closed_tx = closed_tx.clone();
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    let Some(name) = line.split_whitespace().nth(1).map(str::to_owned) else { return };
                    while !line.is_empty() && line != "\r\n" {
                        line.clear();
                        stream.read_line(&mut line).await.unwrap();
                    }
                    requests_tx.send(name.clone()).unwrap();
                    let mut stream = stream.into_inner();
                    if name == "/steady" {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nn").await.unwrap();
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        stream.write_all(b"e").await.unwrap();
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        stream.write_all(b"w").await.unwrap();
                        return;
                    }
                    if name == "/hold" {
                        // No response completion until the client cancels.
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nn").await.unwrap();
                        slow_seen.notify_one();
                        let mut byte = [0u8; 1];
                        let result = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut byte)).await;
                        let cancelled = matches!(&result, Ok(Ok(0)))
                            || matches!(&result, Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset);
                        if cancelled { close_seen.notify_one(); }
                        closed_tx.send(cancelled).unwrap();
                        return;
                    }
                    if name == "/winner" {
                        slow_seen.notified().await;
                    } else if name == "/good" {
                        bad_seen.notified().await;
                    } else if name == "/tail" {
                        // This later file cannot finish until the loser socket closes,
                        // so the CLI process itself must still be alive at cancellation.
                        close_seen.notified().await;
                    }
                    let body = if name.starts_with("/bad") { b"bad" } else { b"new" };
                    // Ensure the response leaves the socket before notifying /good.
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n").await;
                    let _ = stream.write_all(body).await;
                    if name == "/bad" { bad_seen.notify_one(); }
                });
            }
        });
        let http = |name: &str| json!({"kind":"http","locator":format!("http://{endpoint}/{name}"),"content":hash});
        let deliver = |dest: &Path| dest.to_str().unwrap().to_owned();
        let output = dir.path().join("fast");
        write_sources(&sources, json!({"file":[http("hold"), http("winner")], "z-tail":[http("tail")]}));
        let result = tokio::time::timeout(Duration::from_secs(10),
            w.cli_ok("laptop", &["drive", "deliver", "work:/", &deliver(&output), "--at", pin, "--sources", sources.to_str().unwrap(), "--race"])).await.unwrap();
        assert_eq!(result["transferred_bytes"], 6);
        assert_eq!(fs::read(output.join("file")).unwrap(), b"new");
        assert_eq!(fs::read(output.join("z-tail")).unwrap(), b"new");
        assert!(tokio::time::timeout(Duration::from_secs(5), closed.recv()).await.unwrap().unwrap(),
            "the unfinished HTTP body must be disconnected, not just ignored by the caller");
        let mut seen = vec![requests.try_recv().unwrap(), requests.try_recv().unwrap(), requests.try_recv().unwrap()];
        seen.sort();
        assert_eq!(seen, vec!["/hold", "/tail", "/winner"]);
        assert!(requests.try_recv().is_err());

        // Actual body progress spans longer than the startup grace period but
        // never stalls for that duration. Do not contact the alternate mirror.
        let output = dir.path().join("steady");
        write_sources(&sources, json!({"file":[http("steady"), http("must-not-reach")]}));
        w.cli_ok("laptop", &["drive", "deliver", "work:/", &deliver(&output), "--at", pin, "--sources", sources.to_str().unwrap(), "--race"]).await;
        assert_eq!(fs::read(output.join("file")).unwrap(), b"new");
        assert_eq!(requests.try_recv().unwrap(), "/steady");
        assert!(requests.try_recv().is_err(), "steady progress must not duplicate a download");

        let output = dir.path().join("verified");
        write_sources(&sources, json!({"file":[http("bad"), http("bad"), http("good")]}));
        w.cli_ok("laptop", &["drive", "deliver", "work:/", &deliver(&output), "--at", pin, "--sources", sources.to_str().unwrap(), "--race"]).await;
        assert_eq!(fs::read(output.join("file")).unwrap(), b"new");
        let mut seen = vec![requests.try_recv().unwrap(), requests.try_recv().unwrap()];
        seen.sort();
        assert_eq!(seen, vec!["/bad", "/good"]);
        assert!(requests.try_recv().is_err(), "duplicate locator must not be requested twice");

        // Both HTTP replies are corrupt. Only then may the pinned Workspace
        // fallback run, and its content must remain the exact target snapshot.
        let output = dir.path().join("fallback");
        write_sources(&sources, json!({"file":[http("bad1"), http("bad2")]}));
        w.cli_ok("laptop", &["drive", "deliver", "work:/", &deliver(&output), "--at", pin, "--sources", sources.to_str().unwrap(), "--race"]).await;
        assert_eq!(fs::read(output.join("file")).unwrap(), b"new");
        let mut seen = vec![requests.try_recv().unwrap(), requests.try_recv().unwrap()];
        seen.sort();
        assert_eq!(seen, vec!["/bad1", "/bad2"]);
        assert!(requests.try_recv().is_err());
        server.abort();
    });
}

// covers: R282
// Recovery is exercised at the delivery API, with a fault injected at the
// real daemon control boundary. All other operations use the real backend.
#[test]
fn private_download_recovers_verified_files_after_interruption() {
    use nexus_cli::Ctl;
    use nexus_runtime::CtlClient;
    use nexus_wire::{CtlRequest, DriveRequest};
    use std::{io, sync::atomic::{AtomicUsize, Ordering}};
    struct FaultCtl<'a> {
        inner: &'a nexus_cli::UnixCtl,
        block_tail: bool,
        first: AtomicUsize,
        tail: AtomicUsize,
    }
    impl Ctl for FaultCtl<'_> {
        async fn open(&self, req: CtlRequest) -> io::Result<CtlClient> {
            if let CtlRequest::Drive(DriveRequest::Cat { path, .. }) = &req {
                if path == "work:/a" {
                    self.first.fetch_add(1, Ordering::SeqCst);
                } else if path == "work:/z" {
                    self.tail.fetch_add(1, Ordering::SeqCst);
                    if self.block_tail {
                        return Err(io::Error::new(io::ErrorKind::ConnectionReset, "injected disconnect"));
                    }
                }
            }
            self.inner.open(req).await
        }
    }
    run_real(&["laptop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        let dir = tempfile::tempdir().unwrap();
        let ctl = nexus_cli::UnixCtl::new(&w.data_dir("laptop"), None);
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/a"], b"old").await.code, 0);
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/z"], b"tail").await.code, 0);
        let commit = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "pinned"]).await;
        let pin = commit["commit"].as_str().unwrap();
        let disconnected = FaultCtl { inner: &ctl, block_tail: true,
            first: AtomicUsize::new(0), tail: AtomicUsize::new(0) };
        let interrupted = nexus_cli::drive::download_private(&disconnected, dir.path(), "resume", "work:/", pin).await;
        assert_eq!(interrupted["ok"], false);
        let owner = dir.path().join("downloads/resume");
        assert!(!owner.join("content").exists());
        assert_eq!(fs::read(owner.join(".partial/a")).unwrap(), b"old");
        assert_eq!(disconnected.first.load(Ordering::SeqCst), 1);
        assert_eq!(disconnected.tail.load(Ordering::SeqCst), 3);

        let reconnected = FaultCtl { inner: &ctl, block_tail: false,
            first: AtomicUsize::new(0), tail: AtomicUsize::new(0) };
        // Different path under same job is never accepted.
        let mismatch = nexus_cli::drive::download_private(&reconnected, dir.path(), "resume", "work:/a", pin).await;
        assert_eq!(mismatch["ok"], false);
        assert!(!owner.join("content").exists());
        // New controller is a fresh invocation; existing bytes must be verified.
        let receipt = nexus_cli::drive::download_private(&reconnected, dir.path(), "resume", "work:/", pin).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        assert_eq!(receipt["reused_files"], 1);
        assert_eq!(receipt["bytes"], 7);
        assert_eq!(receipt["reused_payload_bytes"], 3);
        assert_eq!(receipt["materialized_payload_bytes"], 4);
        assert_eq!(reconnected.first.load(Ordering::SeqCst), 0, "verified file must not be fetched again");
        assert_eq!(reconnected.tail.load(Ordering::SeqCst), 1);
        assert_eq!(fs::read(owner.join("content/a")).unwrap(), b"old");
        assert_eq!(fs::read(owner.join("content/z")).unwrap(), b"tail");
        assert!(!owner.join(".partial").exists());
        let duplicate = nexus_cli::drive::download_private(&reconnected, dir.path(), "resume", "work:/", pin).await;
        assert_eq!(duplicate["ok"], true, "{duplicate}");
        assert_eq!(duplicate["bytes"], 7);
        assert_eq!(duplicate["reused_payload_bytes"], 7);
        assert_eq!(duplicate["materialized_payload_bytes"], 0);
        assert_eq!(reconnected.tail.load(Ordering::SeqCst), 1, "lost success receipt must not fetch again");

        let interrupted = nexus_cli::drive::download_private(&disconnected, dir.path(), "corrupt", "work:/", pin).await;
        assert_eq!(interrupted["ok"], false);
        let owner = dir.path().join("downloads/corrupt");
        fs::write(owner.join(".partial/a"), b"bad").unwrap();
        let receipt = nexus_cli::drive::download_private(&reconnected, dir.path(), "corrupt", "work:/", pin).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        assert_eq!(receipt["reused_files"], 0);
        assert_eq!(receipt["reused_payload_bytes"], 0);
        assert_eq!(receipt["materialized_payload_bytes"], 7);
        assert_eq!(fs::read(owner.join("content/a")).unwrap(), b"old");
        assert_eq!(reconnected.first.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn scoped_source_uses_native_manifest_and_private_publication() {
    use nexus_cli::{Ctl, drive::{PrivateSourceIdentity, PrivateSourceRequest, PrivateStreamSource, download_private_from_source}};
    use nexus_runtime::CtlClient;
    use nexus_wire::{CtlRequest, DriveRequest};
    use std::{cell::Cell, io, sync::{Mutex, MutexGuard}};
    use nexus_drive_core::{chunk, FileManifest, Hash};
    struct MetadataOnly<'a>(&'a nexus_cli::UnixCtl);
    impl Ctl for MetadataOnly<'_> {
        async fn open(&self, req: CtlRequest) -> io::Result<CtlClient> {
            assert!(matches!(&req, CtlRequest::Drive(DriveRequest::Ls { .. })),
                "explicit source must not fall back to Workspace Cat");
            self.0.open(req).await
        }
    }
    struct Source<'a> {
        job: &'a str, pin: &'a str, mode: &'a str, opens: Cell<usize>, checks: Cell<usize>, owner_checks: Cell<usize>,
        revoked: Mutex<bool>, identity: PrivateSourceIdentity, deadline: std::time::Instant,
    }
    impl<'a> Source<'a> {
        fn new(job: &'a str, pin: &'a str, mode: &'a str) -> Self {
            Self { job, pin, mode, opens: Cell::new(0), checks: Cell::new(0), owner_checks: Cell::new(0), revoked: Mutex::new(false), identity: PrivateSourceIdentity::new("fixture-source", 1).unwrap(), deadline: std::time::Instant::now() + std::time::Duration::from_secs(300) }
        }
        fn check_request(&self, req: &PrivateSourceRequest<'_>) {
            assert_eq!(req.job, self.job);
            assert_eq!(req.commit, self.pin);
            let expected = match req.path { "work:/a" => b"old!", "work:/z" => b"tail", _ => panic!("unexpected path") };
            assert_eq!(req.size, expected.len() as u64);
            assert_eq!(req.content, Hash::of(&FileManifest::from_chunks(&chunk::chunk_all(expected)).encode()));
        }
    }
    impl PrivateStreamSource for Source<'_> {
        fn identity(&self) -> &PrivateSourceIdentity { &self.identity }
        fn publication_deadline(&self) -> std::time::Instant { self.deadline }
        type Reader = io::Cursor<Vec<u8>>;
        type PublicationGuard<'a> = MutexGuard<'a, bool> where Self: 'a;
        async fn verify_before_publication(&self, requests: &[PrivateSourceRequest<'_>]) -> io::Result<()> {
            self.owner_checks.set(self.owner_checks.get() + 1);
            for req in requests { self.check_request(req); }
            if self.mode == "owner-denied" { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "owner changed")); }
            Ok(())
        }
        fn publication_guard<'a>(&'a self, requests: &[PrivateSourceRequest<'_>])
            -> io::Result<Self::PublicationGuard<'a>> {
            // Deterministically simulate callback revocation immediately before
            // acquiring the publication guard, not during earlier reads.
            if self.mode == "publish-denied" { *self.revoked.lock().unwrap() = true; }
            let guard = self.revoked.lock().unwrap();
            if *guard { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "revoked")); }
            for req in requests { self.check_request(req); }
            Ok(guard)
        }
        fn current(&self, req: &PrivateSourceRequest<'_>) -> bool {
            self.check_request(req);
            if *self.revoked.lock().unwrap() { return false; }
            let n = self.checks.get();
            self.checks.set(n + 1);
            match self.mode {
                "denied" => false,
                "lost" => n < 2,
                "tail-denied" => req.path != "work:/z",
                _ => true,
            }
        }
        async fn open(&self, req: &PrivateSourceRequest<'_>) -> io::Result<Self::Reader> {
            self.opens.set(self.opens.get() + 1);
            let bytes = match (self.mode, req.path) {
                ("corrupt", _) => b"bad!".as_slice(),
                ("partial", _) => b"o".as_slice(),
                ("excess", _) => b"extra".as_slice(),
                (_, "work:/a") => b"old!".as_slice(),
                (_, "work:/z") => b"tail".as_slice(),
                _ => unreachable!(),
            };
            Ok(io::Cursor::new(bytes.to_vec()))
        }
    }
    run_real(&["laptop"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        let dir = tempfile::tempdir().unwrap();
        let ctl = nexus_cli::UnixCtl::new(&w.data_dir("laptop"), None);
        let no_cat = MetadataOnly(&ctl);
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/a"], b"old!").await.code, 0);
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/z"], b"tail").await.code, 0);
        w.cli_ok("laptop", &["drive", "mkdir", "work:/empty"]).await;
        let commit = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "pinned"]).await;
        let pin = commit["commit"].as_str().unwrap();
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/a"], b"new!").await.code, 0);
        w.cli_ok("laptop", &["drive", "commit", "work", "-m", "new"]).await;
        // A concrete registered source cannot authorize an empty batch. The
        // permissive test adapter would otherwise accept it without file checks.
        let empty_source = Source::new("registered-empty", pin, "good");
        let empty = download_private_from_source(&no_cat, dir.path(), "registered-empty", "work:/empty", pin, &empty_source).await;
        assert_eq!(empty["ok"], false, "{empty}");
        assert_eq!(empty_source.opens.get(), 0);
        assert!(!dir.path().join("downloads/registered-empty").exists());
        let ordinary_empty = nexus_cli::drive::download_private(&no_cat, dir.path(), "ordinary-empty", "work:/empty", pin).await;
        assert_eq!(ordinary_empty["ok"], true, "{ordinary_empty}");
        assert!(dir.path().join("downloads/ordinary-empty/content").is_dir());
        for (job, mode, expected_opens) in [("denied","denied",0), ("lost","lost",1),
            ("corrupt","corrupt",1), ("partial","partial",1), ("excess","excess",1)] {
            let source = Source::new(job, pin, mode);
            let receipt = download_private_from_source(&no_cat, dir.path(), job, "work:/", pin, &source).await;
            assert_eq!(receipt["ok"], false, "{receipt}");
            assert_eq!(source.opens.get(), expected_opens);
            assert!(!dir.path().join("downloads").join(job).join("content").exists());
            assert!(!dir.path().join("downloads").join(job).join(".partial/a").exists());
        }
        let source = Source::new("publish-denied", pin, "publish-denied");
        let denied = download_private_from_source(&no_cat, dir.path(), "publish-denied", "work:/", pin, &source).await;
        assert_eq!(denied["ok"], false, "{denied}");
        assert_eq!(source.opens.get(), 2);
        let denied_owner = dir.path().join("downloads/publish-denied");
        assert!(!denied_owner.join("content").exists());
        assert_eq!(fs::read(denied_owner.join(".partial/a")).unwrap(), b"old!");
        assert_eq!(fs::read(denied_owner.join(".partial/z")).unwrap(), b"tail");
        // Restart with all bytes staged must still obtain a fresh publication guard.
        let retry = Source::new("publish-denied", pin, "publish-denied");
        let denied = download_private_from_source(&no_cat, dir.path(), "publish-denied", "work:/", pin, &retry).await;
        assert_eq!(denied["ok"], false);
        assert_eq!(retry.opens.get(), 0);
        assert!(!denied_owner.join("content").exists());
        // A fully staged restart must verify live owner again, not only the registry lock.
        let retry = Source::new("publish-denied", pin, "owner-denied");
        let denied = download_private_from_source(&no_cat, dir.path(), "publish-denied", "work:/", pin, &retry).await;
        assert_eq!(denied["ok"], false);
        assert_eq!(retry.opens.get(), 0);
        assert_eq!(retry.owner_checks.get(), 1);
        assert!(!denied_owner.join("content").exists());
        // Cat resume and a different registered source cannot adopt this stage.
        let local = nexus_cli::drive::download_private(&no_cat, dir.path(), "publish-denied", "work:/", pin).await;
        assert_eq!(local["ok"], false);
        let mut different = Source::new("publish-denied", pin, "good");
        different.identity = PrivateSourceIdentity::new("different-source", 1).unwrap();
        let denied = download_private_from_source(&no_cat, dir.path(), "publish-denied", "work:/", pin, &different).await;
        assert_eq!(denied["ok"], false);
        assert_eq!(different.opens.get(), 0);
        assert!(PrivateSourceIdentity::new("fixture-source", 2).is_err());
        // The same registered source with a fresh authorized guard can publish.
        let retry = Source::new("publish-denied", pin, "good");
        let recovered = download_private_from_source(&no_cat, dir.path(), "publish-denied", "work:/", pin, &retry).await;
        assert_eq!(recovered["ok"], true, "{recovered}");
        assert_eq!(retry.opens.get(), 0);
        assert_eq!(recovered["reused_payload_bytes"], 8);
        let source = Source::new("resume", pin, "tail-denied");
        let interrupted = download_private_from_source(&no_cat, dir.path(), "resume", "work:/", pin, &source).await;
        assert_eq!(interrupted["ok"], false);
        assert_eq!(source.opens.get(), 1);
        let owner = dir.path().join("downloads/resume");
        assert_eq!(fs::read(owner.join(".partial/a")).unwrap(), b"old!");
        assert!(!owner.join("content").exists());
        let source = Source::new("resume", pin, "good");
        let receipt = download_private_from_source(&no_cat, dir.path(), "resume", "work:/", pin, &source).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        assert_eq!(receipt["snapshot"], pin);
        assert_eq!(receipt["reused_payload_bytes"], 4);
        assert_eq!(receipt["materialized_payload_bytes"], 4);
        assert_eq!(source.opens.get(), 1);
        assert_eq!(fs::read(owner.join("content/a")).unwrap(), b"old!");
        assert_eq!(fs::read(owner.join("content/z")).unwrap(), b"tail");
        // Recovery needs current authorization even when content was published
        // already. Revocation must not delete the old content or make a body GET.
        for mode in ["owner-denied", "publish-denied"] {
            let revoked_after_publish = Source::new("resume", pin, mode);
            let denied = download_private_from_source(&no_cat, dir.path(), "resume", "work:/", pin, &revoked_after_publish).await;
            assert_eq!(denied["ok"], false, "{denied}");
            assert_eq!(revoked_after_publish.opens.get(), 0);
            assert_eq!(revoked_after_publish.owner_checks.get(), 1);
            assert_eq!(fs::read(owner.join("content/a")).unwrap(), b"old!");
        }
        let fresh = Source::new("resume", pin, "good");
        let duplicate = download_private_from_source(&no_cat, dir.path(), "resume", "work:/", pin, &fresh).await;
        assert_eq!(duplicate["ok"], true, "{duplicate}");
        assert_eq!(duplicate["reused_payload_bytes"], 8);
        assert_eq!(duplicate["materialized_payload_bytes"], 0);
        assert_eq!(fresh.opens.get(), 0);
        assert_eq!(fresh.owner_checks.get(), 1);

        // Exact single-file case used by Android HTTPS. A verified staged file
        // after publication denial can be published with new authorization
        // without a second source body; existing content can then be recovered.
        let first = Source::new("one-file", pin, "publish-denied");
        let denied = download_private_from_source(&no_cat, dir.path(), "one-file", "work:/a", pin, &first).await;
        assert_eq!(denied["ok"], false, "{denied}");
        assert_eq!(first.opens.get(), 1);
        let one = dir.path().join("downloads/one-file");
        assert_eq!(fs::read(one.join(".partial/a")).unwrap(), b"old!");
        assert!(!one.join("content").exists());
        let allowed = Source::new("one-file", pin, "good");
        let recovered = download_private_from_source(&no_cat, dir.path(), "one-file", "work:/a", pin, &allowed).await;
        assert_eq!(recovered["ok"], true, "{recovered}");
        assert_eq!(recovered["reused_payload_bytes"], 4);
        assert_eq!(recovered["materialized_payload_bytes"], 0);
        assert_eq!(allowed.opens.get(), 0);
        assert!(!one.join(".partial").exists());
        let mut expired = Source::new("one-file", pin, "good");
        expired.deadline = std::time::Instant::now();
        let denied = download_private_from_source(&no_cat, dir.path(), "one-file", "work:/a", pin, &expired).await;
        assert_eq!(denied["ok"], false);
        assert_eq!(expired.opens.get(), 0);
        assert_eq!(expired.owner_checks.get(), 0);
        assert_eq!(fs::read(one.join("content/a")).unwrap(), b"old!");
        let changed = Source::new("one-file", pin, "good");
        let denied = download_private_from_source(&no_cat, dir.path(), "one-file", "work:/z", pin, &changed).await;
        assert_eq!(denied["ok"], false);
        assert_eq!(changed.opens.get(), 0);
        assert_eq!(changed.owner_checks.get(), 0);
        let fresh = Source::new("one-file", pin, "good");
        let receipt = download_private_from_source(&no_cat, dir.path(), "one-file", "work:/a", pin, &fresh).await;
        assert_eq!(receipt["ok"], true, "{receipt}");
        assert_eq!(receipt["reused_payload_bytes"], 4);
        assert_eq!(receipt["materialized_payload_bytes"], 0);
        assert_eq!(fresh.opens.get(), 0);
        assert_eq!(fresh.owner_checks.get(), 1);
        assert_eq!(fs::read(one.join("content/a")).unwrap(), b"old!");
    });
}

#[test]
fn owner_source_registry_real_cli() {
    use nexus_cli::source_authority::{Descriptor, PinnedSourceAuthority, hold_current, hold_current_batch};
    use nexus_cli::drive::{PrivateSourceIdentity, PrivateSourceRequest};
    run_real(&["laptop", "other"], env!("CARGO_BIN_EXE_nexus"), |w| async move {
        w.cli_ok("laptop", &["init", "--skip-recovery-check"]).await;
        w.cli_ok("other", &["init", "--skip-recovery-check"]).await;
        let data_dir = w.data_dir("laptop");
        let other_dir = w.data_dir("other");
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&other_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let agent = w.cli_ok("laptop", &["agent", "issue", "--label", "bot", "--grant", "node.info@**", "--ttl", "1h"]).await;
        let credential = agent["credential"].as_str().unwrap();
        w.cli_ok("laptop", &["drive", "create", "work"]).await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/asset"], b"one").await.code, 0);
        let v1 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v1"]).await;
        let pin = v1["commit"].as_str().unwrap();
        let manifest = content(&w, pin, "work:/asset").await;
        assert_eq!(w.cli_with_stdin("laptop", &["drive", "put", "work:/asset"], b"two").await.code, 0);
        let v2 = w.cli_ok("laptop", &["drive", "commit", "work", "-m", "v2"]).await;
        let pin2 = v2["commit"].as_str().unwrap();
        let fingerprint = "a".repeat(64);
        let args = ["drive", "source", "register", "s1", "work:/asset", "--at", pin,
            "--https", "https://owner-approved.invalid/content", "--cert-sha256", &fingerprint];
        assert_ne!(w.cli("laptop", &args).await.code, 0);
        let mut approved = args.to_vec();
        approved.push("--approve");
        let mut as_agent = vec!["--agent", credential];
        as_agent.extend(approved.iter().copied());
        assert_eq!(w.cli("laptop", &as_agent).await.code, nexus_cli::EXIT_DENIED);
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(w.cli("laptop", &approved).await.code, 0);
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let output = w.cli("laptop", &approved).await;
        assert_eq!(output.code, 0, "{}", output.stderr);
        let value: Value = serde_json::from_str(&output.stdout).unwrap();
        let record: Descriptor = serde_json::from_value(value["source"].clone()).unwrap();
        assert_eq!(record.commit, pin);
        assert_eq!(record.manifest, manifest);
        assert_eq!(record.size, 3);
        assert_eq!(record.revision, 1);
        assert_eq!(record.tls_dns_name, "owner-approved.invalid");
        assert_eq!(record.cert_sha256, fingerprint);
        assert!(!record.revoked);
        assert_ne!(w.cli("laptop", &approved).await.code, 0); // immutable active registration
        let mut bad = approved.clone();
        bad[3] = "bad";
        bad[8] = "https://user:secret@owner-approved.invalid/content";
        assert_ne!(w.cli("laptop", &bad).await.code, 0);
        bad[8] = "https://owner-approved.invalid/content?token=secret";
        assert_ne!(w.cli("laptop", &bad).await.code, 0);
        bad[8] = "http://owner-approved.invalid/content";
        assert_ne!(w.cli("laptop", &bad).await.code, 0);
        bad[8] = "https://owner-approved.invalid/content";
        bad[6] = &pin[..8];
        assert_ne!(w.cli("laptop", &bad).await.code, 0);
        let request = PrivateSourceRequest { job: "job", path: "work:/asset", commit: pin,
            content: manifest.parse().unwrap(), size: 3 };
        let other = PrivateSourceRequest { commit: pin2, ..request.clone() };
        // Actual local owner control socket and exact pinned directory FD,
        // without trusting a caller-supplied owner or path alias.
        let context = PinnedSourceAuthority::open(fs::File::open(&data_dir).unwrap()).await.unwrap();
        let identity = PrivateSourceIdentity::new("s1", 1).unwrap();
        assert_eq!(context.resolve(&identity, "work:/asset", pin).await.unwrap(), record);
        assert!(context.resolve(&identity, "work:/asset", pin2).await.is_err());
        assert!(context.resolve(&identity, "work:/missing", pin).await.is_err());
        assert!(context.owner_current().await.is_ok());
        assert!(context.verify_before_publication(&record, std::slice::from_ref(&request)).await.is_ok());
        assert!(context.verify_before_publication(&record, &[]).await.is_err());
        assert!(context.verify_before_publication(&record, &[request.clone(), request.clone()]).await.is_err());
        let guarded = context.hold_current(&record, &request).unwrap();
        assert_eq!(guarded.descriptors(), std::slice::from_ref(&record));
        drop(guarded);
        let registry = data_dir.join("workspace-source-authority-v1");
        let record_path = registry.join("s1.json");
        let restore = fs::read(&record_path).unwrap();
        let other_registry = other_dir.join("workspace-source-authority-v1");
        fs::create_dir(&other_registry).unwrap();
        fs::set_permissions(&other_registry, fs::Permissions::from_mode(0o700)).unwrap();
        let copied = other_registry.join("s1.json");
        fs::write(&copied, &restore).unwrap();
        fs::set_permissions(&copied, fs::Permissions::from_mode(0o600)).unwrap();
        assert_ne!(w.cli("other", &["drive", "source", "inspect", "s1"]).await.code, 0);
        assert!(hold_current(&other_dir, record.owner, &record, &request).is_err());
        let other_context = PinnedSourceAuthority::open(fs::File::open(&other_dir).unwrap()).await.unwrap();
        assert!(other_context.resolve(&identity, "work:/asset", pin).await.is_err());
        assert!(other_context.hold_current(&record, &request).is_err());
        assert!(other_context.verify_before_publication(&record, std::slice::from_ref(&request)).await.is_err());

        // A path-based local CLI invocation rejects profile and registry symlinks.
        let link_parent = tempfile::tempdir().unwrap();
        let linked_profile = link_parent.path().join("profile");
        symlink(&data_dir, &linked_profile).unwrap();
        let linked = std::process::Command::new(env!("CARGO_BIN_EXE_nexus"))
            .arg("--data-dir").arg(&linked_profile).args(["drive", "source", "inspect", "s1"])
            .output().unwrap();
        assert!(!linked.status.success());
        let displaced = data_dir.join("registry-displaced");
        fs::rename(&registry, &displaced).unwrap();
        symlink(&displaced, &registry).unwrap();
        assert_ne!(w.cli("laptop", &["drive", "source", "inspect", "s1"]).await.code, 0);
        fs::remove_file(&registry).unwrap();
        fs::rename(&displaced, &registry).unwrap();

        fs::set_permissions(&registry, fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(w.cli("laptop", &["drive", "source", "inspect", "s1"]).await.code, 0);
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&record_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(w.cli("laptop", &["drive", "source", "inspect", "s1"]).await.code, 0);
        fs::set_permissions(&record_path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = registry.join("alias");
        fs::hard_link(&record_path, &alias).unwrap();
        assert_ne!(w.cli("laptop", &["drive", "source", "inspect", "s1"]).await.code, 0);
        fs::remove_file(&alias).unwrap();
        fs::write(&record_path, b"malformed").unwrap();
        assert_ne!(w.cli("laptop", &["drive", "source", "inspect", "s1"]).await.code, 0);
        fs::write(&record_path, &restore).unwrap();
        assert!(hold_current(&data_dir, record.owner, &record, &other).is_err());
        let mut second = approved.clone();
        second[3] = "s2";
        let second = w.cli("laptop", &second).await;
        assert_eq!(second.code, 0, "{}", second.stderr);
        let second_value: Value = serde_json::from_str(&second.stdout).unwrap();
        let record2: Descriptor = serde_json::from_value(second_value["source"].clone()).unwrap();
        assert!(hold_current_batch(&data_dir, record.owner, &[(&record, &request), (&record, &request)]).is_err());
        let guard = hold_current_batch(&data_dir, record.owner, &[(&record, &request), (&record2, &request)]).unwrap();
        assert_eq!(guard.descriptors(), &[record.clone(), record2]);
        // Locked publication cannot race a successful revoke.
        assert_ne!(w.cli("laptop", &["drive", "source", "revoke", "s1", "--revision", "1", "--approve"]).await.code, 0);
        drop(guard);
        assert_ne!(w.cli("laptop", &["drive", "source", "revoke", "s1", "--revision", "2", "--approve"]).await.code, 0);
        assert_ne!(w.cli("laptop", &["drive", "source", "revoke", "s1", "--revision", "1"]).await.code, 0);
        let output = w.cli("laptop", &["drive", "source", "revoke", "s1", "--revision", "1", "--approve"]).await;
        assert_eq!(output.code, 0, "{}", output.stderr);
        assert!(hold_current(&data_dir, record.owner, &record, &request).is_err());
        assert!(context.resolve(&identity, "work:/asset", pin).await.is_err());
        assert!(context.hold_current(&record, &request).is_err());
        assert!(context.verify_before_publication(&record, std::slice::from_ref(&request)).await.is_err());
        w.restart("laptop", &["--local-only"]).await;
        let inspect = w.cli("laptop", &["drive", "source", "inspect", "s1"]).await;
        assert_eq!(inspect.code, 0);
        let value: Value = serde_json::from_str(&inspect.stdout).unwrap();
        assert_eq!(value["source"]["revoked"], true);
        assert_eq!(value["source"]["revision"], 2);
        assert_ne!(w.cli("laptop", &approved).await.code, 0); // tombstone never re-used
    });
}
