//! Loopback-only synthetic relay with a disposable test identity.
use aegis_hub::client::Client;
use anyhow::{ensure, Result};
use std::path::Path;
#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    ensure!(a.len() == 3, "missing test arguments");
    let f = Path::new(&a[0]);
    let origin = Client::team_info(f)?.0;
    ensure!(
        origin.starts_with("https://127.0.0.1:") && origin[18..].parse::<u16>().is_ok(),
        "loopback test only"
    );
    let addr = a[1].parse::<std::net::SocketAddr>()?;
    ensure!(addr.ip().is_loopback(), "loopback only");
    let host = Client::from_team(f, true)?;
    let requests = host.pending().await?;
    ensure!(
        requests.len() == 1 && requests[0].web_client && requests[0].requested_control,
        "test request required"
    );
    let s = &requests[0];
    host.decide(&s.id, true, true, &a[2]).await?;
    println!("SCOPE {} {}", s.id, s.technician_key);
    let connection = tokio::net::TcpStream::connect(addr).await?;
    host.relay(&s.id, connection).await?;
    Ok(())
}
