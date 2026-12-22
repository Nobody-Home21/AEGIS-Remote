//! Synthetic lab only. Sends known bytes between local sockets. No desktop or inputs.
use aegis_hub::{client::Client, SessionPhase};
use anyhow::{ensure, Result};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn local() -> Result<(TcpStream, TcpStream)> {
    let local = TcpListener::bind("127.0.0.1:0").await?;
    let sock = TcpStream::connect(local.local_addr()?).await?;
    Ok((sock, local.accept().await?.0))
}
async fn exchange(receiver: Client, caller: Client) -> Result<()> {
    let target = receiver.web_capable_heartbeat().await?;
    let req = caller.request(&target, false).await?;
    ensure!(
        req.phase == SessionPhase::Pending && req.support_id == target,
        "expected local decision"
    );
    let incoming = receiver.pending().await?;
    ensure!(
        incoming.len() == 1 && incoming[0].id == req.id,
        "a single test request required"
    );
    let signing = p384::ecdsa::SigningKey::from_bytes((&[9u8; 48]).into())?;
    let sec1 = hex::encode(signing.verifying_key().to_encoded_point(false).as_bytes());
    receiver.decide(&req.id, true, false, &sec1).await?;
    let state = caller.session(&req.id).await?;
    ensure!(
        !state.approved_control && state.phase == SessionPhase::HostApprovedTransportOnly,
        "invalid approval"
    );
    let (mut a, asock) = local().await?;
    let (mut b, bsock) = local().await?;
    let c = caller.clone();
    let id = req.id.clone();
    let forward = tokio::spawn(async move { c.relay(&id, asock).await });
    let id = req.id.clone();
    let backward = tokio::spawn(async move { receiver.relay(&id, bsock).await });
    let packet = vec![58u8; 262144];
    let mut copy = vec![0u8; packet.len()];
    tokio::try_join!(a.write_all(&packet), b.read_exact(&mut copy))?;
    ensure!(copy == packet, "data changed");
    b.write_all(b"reply").await?;
    a.read_exact(&mut copy[..5]).await?;
    ensure!(&copy[..5] == b"reply", "return data changed");
    ensure!(
        caller.revoke(&req.id).await?.phase == SessionPhase::Revoked,
        "not revoked"
    );
    let _ = forward.await?;
    let _ = backward.await?;
    Ok(())
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    ensure!(
        args.len() == 2,
        "Supply the two synthetic loopback profiles"
    );
    let host = Path::new(&args[0]);
    let full = Path::new(&args[1]);
    for f in [host, full] {
        let origin = Client::team_info(f)?.0;
        ensure!(
            origin.starts_with("https://127.0.0.1:") && origin[18..].parse::<u16>().is_ok(),
            "loopback lab only"
        );
    }
    let full_host = Client::from_team(full, true)?;
    let full_tech = Client::from_config(full)?;
    ensure!(
        full_host.identity().await?.role == "host"
            && full_tech.identity().await?.role == "technician",
        "roles unavailable"
    );
    let client = Client::from_config(host)?;
    ensure!(client.devices().await.is_err(), "host role cannot browse");
    timeout(Duration::from_secs(20), exchange(client, full_tech)).await??;
    println!("PASS approved account relay, bidirectional data, Full dual role and revocation");
    Ok(())
}
