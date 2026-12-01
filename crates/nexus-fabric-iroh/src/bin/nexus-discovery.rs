#[cfg(not(target_arch = "wasm32"))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let listen = match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => "127.0.0.1:8080".to_string(),
        (Some("--listen"), Some(addr), None) => addr,
        (Some("--help" | "-h"), None, None) => {
            println!("Usage: nexus-discovery [--listen <address>]");
            return Ok(());
        }
        _ => return Err(std::io::Error::other("Usage: nexus-discovery [--listen <address>]")),
    };
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("http://{}", listener.local_addr()?);
    nexus_fabric_iroh::enrollment::serve(listener).await
}

#[cfg(target_arch = "wasm32")]
fn main() {}
