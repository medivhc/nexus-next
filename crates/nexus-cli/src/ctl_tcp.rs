//! Opt-in Linux owner control for runtimes without Unix domain sockets.
use ring::hmac;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(2);

pub struct Listener {
    listener: TcpListener,
    key: [u8; 32],
    endpoint: PathBuf,
    dev: u64,
    ino: u64,
}

pub fn enabled() -> bool {
    std::env::var_os("NEXUS_LOCAL_CONTROL_TCP").is_some_and(|v| v == "1")
}

fn marker(path: &Path) -> PathBuf {
    path.with_extension("sock.tcp")
}

fn random() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(bytes)
}

fn auth_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Nexus loopback control authentication failed")
}

fn auth_data(role: u8, server: &[u8; 32], client: &[u8; 32]) -> [u8; 65] {
    let mut msg = [0; 65];
    msg[0] = role;
    msg[1..33].copy_from_slice(server);
    msg[33..].copy_from_slice(client);
    msg
}

pub async fn bind(path: &Path) -> io::Result<Listener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let key = random()?;
    let endpoint = marker(path);
    // Exclusive creation avoids replacing another daemon's endpoint/key.
    let mut file = OpenOptions::new().write(true).mode(0o600).create_new(true).open(&endpoint)?;
    let meta = file.metadata()?;
    let result = file.write_all(&port.to_be_bytes()).and_then(|_| file.write_all(&key));
    if let Err(error) = result {
        let _ = std::fs::remove_file(&endpoint);
        return Err(error);
    }
    Ok(Listener { listener, key, endpoint, dev: meta.dev(), ino: meta.ino() })
}

impl Drop for Listener {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.endpoint)
            .is_ok_and(|m| (m.dev(), m.ino()) == (self.dev, self.ino))
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

async fn authenticate_server(stream: &mut TcpStream, secret: &[u8; 32]) -> io::Result<()> {
    let server = random()?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    stream.write_all(&server).await?;
    let mut client = [0; 32];
    let mut proof = [0; 32];
    stream.read_exact(&mut client).await?;
    stream.read_exact(&mut proof).await?;
    hmac::verify(&key, &auth_data(b'C', &server, &client), &proof).map_err(|_| auth_error())?;
    stream.write_all(hmac::sign(&key, &auth_data(b'S', &server, &client)).as_ref()).await
}

impl Listener {
    pub async fn accept(&self) -> io::Result<TcpStream> {
        loop {
            let (mut stream, _) = self.listener.accept().await?;
            let _ = stream.set_nodelay(true);
            if matches!(tokio::time::timeout(TIMEOUT, authenticate_server(&mut stream, &self.key)).await, Ok(Ok(()))) {
                return Ok(stream);
            }
        }
    }
}

fn endpoint_config(path: &Path) -> io::Result<(u16, [u8; 32])> {
    let mut file: File = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(marker(path))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.len() != 34 {
        return Err(auth_error());
    }
    let mut port = [0; 2];
    let mut key = [0; 32];
    file.read_exact(&mut port)?;
    file.read_exact(&mut key)?;
    Ok((u16::from_be_bytes(port), key))
}

pub async fn connect(path: &Path) -> io::Result<TcpStream> {
    let (port, secret) = endpoint_config(path)?;
    tokio::time::timeout(TIMEOUT, async move {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        let _ = stream.set_nodelay(true);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let client = random()?;
        let mut server = [0; 32];
        let mut proof = [0; 32];
        stream.read_exact(&mut server).await?;
        stream.write_all(&client).await?;
        stream.write_all(hmac::sign(&key, &auth_data(b'C', &server, &client)).as_ref()).await?;
        stream.read_exact(&mut proof).await?;
        hmac::verify(&key, &auth_data(b'S', &server, &client), &proof).map_err(|_| auth_error())?;
        Ok(stream)
    }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Nexus loopback control timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // covers: R189
    #[tokio::test]
    async fn rejects_wrong_credential_then_accepts_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = bind(&path).await.unwrap();
        let address = listener.listener.local_addr().unwrap();
        assert!(address.ip().is_loopback());
        assert_eq!(std::fs::metadata(marker(&path)).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(bind(&path).await.is_err(), "must not replace an active endpoint");
        let server = tokio::spawn(async move {
            let mut client = listener.accept().await.unwrap();
            client.write_all(b"ok").await.unwrap();
        });
        let mut wrong = TcpStream::connect(address).await.unwrap();
        wrong.read_exact(&mut [0; 32]).await.unwrap();
        wrong.write_all(&[0; 64]).await.unwrap();
        assert_eq!(wrong.read(&mut [0; 1]).await.unwrap(), 0);
        let mut owner = connect(&path).await.unwrap();
        let mut result = [0; 2];
        owner.read_exact(&mut result).await.unwrap();
        assert_eq!(&result, b"ok");
        server.await.unwrap();
        assert!(!marker(&path).exists());
    }
}
