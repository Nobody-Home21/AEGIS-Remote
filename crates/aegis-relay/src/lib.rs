//! Bounded, **loopback-only** opaque-byte relay laboratory. This crate never
//! parses or decrypts AEGIS encrypted records. It is not a production relay:
//! TLS/mTLS ingress, tenant authorization, ticket issuance, monitoring,
//! regional placement, HA and abuse protection must precede any WAN use.
use rand_core::{OsRng, RngCore};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const MAX_PAIR_BYTES: u64 = 16 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(45);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "relay peer rejected")
}

pub struct OneUseTicket {
    secret: [u8; 32],
    expires: Instant,
}
impl OneUseTicket {
    pub fn generate(now: Instant) -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        Self {
            secret,
            expires: now + Duration::from_secs(60),
        }
    }
    /// Test-only transport of relay tickets; no secret export in release builds.
    #[cfg(test)]
    pub fn client_secret_for_test(&self) -> [u8; 32] {
        self.secret
    }
}
impl Drop for OneUseTicket {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
/// A one-pair relay. Never bind it to a public or private LAN interface.
pub struct RelayLab {
    listener: TcpListener,
    ticket: OneUseTicket,
}
impl RelayLab {
    pub fn bind(bind: SocketAddr, ticket: OneUseTicket) -> io::Result<Self> {
        if !bind.ip().is_loopback() {
            return Err(denied());
        }
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, ticket })
    }
    pub fn addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn run_one(self) -> io::Result<u64> {
        if Instant::now() >= self.ticket.expires {
            return Err(denied());
        }
        let (first, first_role) = self.take_one()?;
        let (second, second_role) = self.take_one()?;
        if first_role == second_role {
            return Err(denied());
        }
        let budget = Arc::new(AtomicU64::new(0));
        let a = first.try_clone()?;
        let b = second.try_clone()?;
        let left_budget = budget.clone();
        let left = thread::spawn(move || copy_opaque(a, second, left_budget));
        let right = thread::spawn(move || copy_opaque(b, first, budget));
        let result_a = left.join().map_err(|_| denied())?;
        let result_b = right.join().map_err(|_| denied())?;
        Ok(result_a? + result_b?)
    }
    fn take_one(&self) -> io::Result<(TcpStream, u8)> {
        if Instant::now() >= self.ticket.expires {
            return Err(denied());
        }
        let (mut socket, peer) = loop {
            if Instant::now() >= self.ticket.expires {
                return Err(denied());
            }
            match self.listener.accept() {
                Ok(pair) => break pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if !peer.ip().is_loopback() {
            return Err(denied());
        }
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut proof = [0u8; 33];
        socket.read_exact(&mut proof)?;
        if (proof[0] != 1 && proof[0] != 2)
            || !bool::from(proof[1..].ct_eq(&self.ticket.secret))
            || Instant::now() >= self.ticket.expires
        {
            return Err(denied());
        }
        Ok((socket, proof[0]))
    }
}
/// Token format is fixed 33 bytes. 1=host;2=controller. No plaintext metadata.
#[cfg(test)]
pub fn send_test_proof(stream: &mut TcpStream, role: u8, secret: &[u8; 32]) -> io::Result<()> {
    if role != 1 && role != 2 {
        return Err(denied());
    }
    let mut proof = [0u8; 33];
    proof[0] = role;
    proof[1..].copy_from_slice(secret);
    stream.write_all(&proof)
}
fn copy_opaque(mut src: TcpStream, mut dst: TcpStream, used: Arc<AtomicU64>) -> io::Result<u64> {
    src.set_read_timeout(Some(IO_TIMEOUT))?;
    dst.set_write_timeout(Some(IO_TIMEOUT))?;
    let started = Instant::now();
    let mut copied = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        if started.elapsed() > DEADLINE {
            break;
        }
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(e) => return Err(e),
        };
        let previous = used.fetch_add(n as u64, Ordering::AcqRel);
        if previous.saturating_add(n as u64) > MAX_PAIR_BYTES {
            return Err(denied());
        }
        dst.write_all(&buf[..n])?;
        copied += n as u64;
    }
    let _ = dst.shutdown(Shutdown::Write);
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_network_listener() {
        let t = OneUseTicket::generate(Instant::now());
        assert!(RelayLab::bind("0.0.0.0:0".parse().unwrap(), t).is_err());
    }
    #[test]
    fn refuses_expired_ticket() {
        let t = OneUseTicket::generate(Instant::now() - Duration::from_secs(120));
        let relay = RelayLab::bind("127.0.0.1:0".parse().unwrap(), t).unwrap();
        assert!(relay.run_one().is_err());
    }
    #[test]
    fn opaque_pair_delivers_bytes() {
        let ticket = OneUseTicket::generate(Instant::now());
        let secret = ticket.client_secret_for_test();
        let relay = RelayLab::bind("127.0.0.1:0".parse().unwrap(), ticket).unwrap();
        let addr = relay.addr().unwrap();
        let worker = thread::spawn(move || relay.run_one());
        let mut host = TcpStream::connect(addr).unwrap();
        send_test_proof(&mut host, 1, &secret).unwrap();
        let mut controller = TcpStream::connect(addr).unwrap();
        send_test_proof(&mut controller, 2, &secret).unwrap();
        host.write_all(b"ciphertext-only-test").unwrap();
        host.shutdown(Shutdown::Write).unwrap();
        controller
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut received = [0u8; 20];
        controller.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ciphertext-only-test");
        controller.shutdown(Shutdown::Write).unwrap();
        assert!(worker.join().unwrap().unwrap() >= 20);
    }
}
