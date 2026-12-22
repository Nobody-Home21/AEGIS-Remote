//! M10 encrypted loopback smoke test, intentionally not an installable host.
//! Demonstrates real TCP framed messages protected by the Rust P-384 + ML-KEM
//! handshake. No actual Windows screen or input is transmitted by this test.
use aegis_crypto::{accept, ClientHello, ClientPending, Context, ServerHello};
use aegis_wire::{Command, Frame, Kind};
use p384::ecdsa::SigningKey;
use rand_core::OsRng;
use std::{
    io,
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn ioerr(e: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
}
fn send_json<T: serde::Serialize>(socket: &mut TcpStream, kind: Kind, data: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(data).map_err(ioerr)?;
    Frame {
        kind,
        sequence: 0,
        payload,
    }
    .write_to(socket)
}
fn receive_json<T: serde::de::DeserializeOwned>(
    socket: &mut TcpStream,
    kind: Kind,
) -> io::Result<T> {
    let frame = Frame::read_from(socket)?;
    if frame.kind != kind || frame.sequence != 0 {
        return Err(ioerr("unexpected handshake message"));
    }
    serde_json::from_slice(&frame.payload).map_err(ioerr)
}

pub fn smoke_test() -> io::Result<()> {
    let identity = SigningKey::random(&mut OsRng);
    let pinned = identity
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server = thread::spawn(move || -> io::Result<()> {
        let (mut socket, peer) = listener.accept()?;
        if !peer.ip().is_loopback() {
            return Err(ioerr("remote peer not permitted"));
        }
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        socket.set_write_timeout(Some(Duration::from_secs(4)))?;
        let hello: ClientHello = receive_json(&mut socket, Kind::ClientHello)?;
        let (reply, mut keys) = accept(&hello, &identity).map_err(ioerr)?;
        send_json(&mut socket, Kind::ServerHello, &reply)?;
        let packet = Frame::read_from(&mut socket)?;
        let payload = keys.open(&packet).map_err(ioerr)?;
        let command = Command::from_json(&payload)?;
        if command != Command::Ping {
            return Err(ioerr("unexpected operation"));
        }
        let reply = keys
            .seal(
                &Command::Status {
                    state: "authenticated-smoke-only".into(),
                }
                .to_json()?,
            )
            .map_err(ioerr)?;
        reply.write_to(&mut socket)?;
        Ok(())
    });
    let mut socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    socket.set_write_timeout(Some(Duration::from_secs(4)))?;
    let context = Context {
        tenant: "smoke-tenant".into(),
        endpoint: "smoke-host".into(),
        technician: "smoke-controller".into(),
        grant_id: "smoke-grant".into(),
    };
    // Ensure the local test identity also satisfies the shared session policy
    // schema. The illustrative handshake field is NOT an authenticated session.
    aegis_session::Binding {
        tenant: context.tenant.clone(),
        device: context.endpoint.clone(),
        technician: context.technician.clone(),
        handshake: "smoke-schema-only".into(),
    }
    .validate()
    .map_err(ioerr)?;
    let pending = ClientPending::new(context).map_err(ioerr)?;
    send_json(&mut socket, Kind::ClientHello, pending.hello())?;
    let reply: ServerHello = receive_json(&mut socket, Kind::ServerHello)?;
    let mut keys = pending.finish(&reply, &pinned).map_err(ioerr)?;
    let packet = keys.seal(&Command::Ping.to_json()?).map_err(ioerr)?;
    packet.write_to(&mut socket)?;
    let packet = Frame::read_from(&mut socket)?;
    let clear = keys.open(&packet).map_err(ioerr)?;
    let response = Command::from_json(&clear)?;
    if response
        != (Command::Status {
            state: "authenticated-smoke-only".into(),
        })
    {
        return Err(ioerr("incorrect response"));
    }
    server.join().map_err(|_| ioerr("server panicked"))??;
    Ok(())
}
#[cfg(test)]
mod tests {
    #[test]
    fn loopback_hybrid_aead_exchange() {
        super::smoke_test().unwrap();
    }
}
