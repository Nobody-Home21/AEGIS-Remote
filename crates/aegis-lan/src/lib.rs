//! M25 foreground attended-LAN locator. Discovery is signed but NOT a substitute
//! for human out-of-band host fingerprint verification or a coordinator grant.
//! UDP probes use only ports 34920-34927; no arbitrary port scan and no WAN.
use p384::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    time::{Duration, Instant},
};

pub const SESSION_PORTS: std::ops::RangeInclusive<u16> = 34920..=34927;
pub const PROTOCOL: &str = "AEGIS-LAN-DISCOVERY/1";
const MAX_REPLY: usize = 1024;
const LOOKUP_DEADLINE: Duration = Duration::from_millis(1400);

pub fn is_lan_address(ip: Ipv4Addr) -> bool {
    ip.is_private()
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && ip != Ipv4Addr::BROADCAST
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    SupportId(String),
    Ip(Ipv4Addr),
}

fn canonical_grouped(value: &str) -> Option<String> {
    if !value.is_ascii() {
        return None;
    }
    match value.len() {
        16 if !value.contains('-') => Some(value.to_owned()),
        19 if value.split('-').all(|g| g.len() == 4) => Some(value.replace('-', "")),
        19 if value.split(' ').all(|g| g.len() == 4) => Some(value.replace(' ', "")),
        _ => None,
    }
}

pub fn parse_target(value: &str) -> Result<Target, &'static str> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<Ipv4Addr>() {
        return if is_lan_address(ip) {
            Ok(Target::Ip(ip))
        } else {
            Err("Only private LAN IPv4 addresses are allowed")
        };
    }
    if value.contains(':') || value.contains('/') || value.contains('.') {
        return Err("Enter a 16-digit LAN Support ID or private IPv4 address; no port is needed");
    }
    let digits = canonical_grouped(value).ok_or("Use 16 digits, optionally grouped in fours")?;
    if digits.len() == 16 && digits.bytes().all(|c| c.is_ascii_digit()) {
        Ok(Target::SupportId(digits))
    } else {
        Err("Enter a 16-digit LAN Support ID or private IPv4 address; no port is needed")
    }
}

pub fn support_id(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    let prefix: [u8; 8] = digest[..8].try_into().expect("SHA-256 length");
    format!(
        "{:016}",
        u64::from_be_bytes(prefix) % 10_000_000_000_000_000
    )
}

pub fn display_id(id: &str) -> String {
    if id.len() == 16 && id.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}-{}-{}-{}", &id[..4], &id[4..8], &id[8..12], &id[12..])
    } else {
        id.to_owned()
    }
}

/// 80-bit human-copyable secret, for one attempt and a two-minute admission.
/// The attended engine uses a separate domain-separated 256-bit proof input.
pub fn new_one_time_code() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut source = [0u8; 16];
    OsRng.fill_bytes(&mut source);
    let mut s = String::with_capacity(19);
    for i in 0..16 {
        if i != 0 && i % 4 == 0 {
            s.push('-');
        }
        s.push(ALPHABET[(source[i] & 31) as usize] as char);
    }
    s
}

fn normalized_code(code: &str) -> Result<zeroize::Zeroizing<String>, &'static str> {
    let mut clean = zeroize::Zeroizing::new(
        canonical_grouped(code.trim()).ok_or("Use 16 characters, optionally grouped in fours")?,
    );
    clean.make_ascii_uppercase();
    if clean.len() != 16
        || !clean
            .bytes()
            .all(|c| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&c))
    {
        return Err("One-time pairing code must have 16 valid characters");
    }
    Ok(clean)
}
pub fn valid_code_format(code: &str) -> bool {
    normalized_code(code).is_ok()
}
pub fn pairing_secret(code: &str) -> Result<String, &'static str> {
    let clean = normalized_code(code)?;
    let mut sha = Sha256::new();
    sha.update(b"AEGIS-ATTENDED-LAN-CODE-V1\0");
    sha.update(clean.as_bytes());
    Ok(hex::encode(sha.finalize()))
}

pub fn fingerprint(pubkey: &[u8]) -> String {
    let digest = Sha256::digest(pubkey);
    hex::encode(&digest[..10]).to_uppercase()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    protocol: String,
    nonce: String,
    target: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    protocol: String,
    nonce: String,
    support_id: String,
    port: u16,
    public_key: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    personal: bool,
    signature: String,
}

fn signed_payload(nonce: &str, id: &str, port: u16, key: &str, personal: bool) -> String {
    let suffix = if personal { "|personal-v1" } else { "" };
    format!("{PROTOCOL}|{nonce}|{id}|{port}|{key}{suffix}")
}

fn challenge(target: &Target, nonce: &str) -> Vec<u8> {
    serde_json::to_vec(&Challenge {
        protocol: PROTOCOL.into(),
        nonce: nonce.into(),
        target: match target {
            Target::SupportId(id) => id.clone(),
            Target::Ip(_) => "*".into(),
        },
    })
    .expect("fixed protocol types serialize")
}

/// Server reply never carries the one-time code. A request for the wrong ID is ignored.
pub fn answer(packet: &[u8], key: &SigningKey, port: u16) -> Option<Vec<u8>> {
    respond(packet, key, port, false)
}
pub fn answer_personal(packet: &[u8], key: &SigningKey, port: u16) -> Option<Vec<u8>> {
    respond(packet, key, port, true)
}
fn respond(packet: &[u8], key: &SigningKey, port: u16, personal: bool) -> Option<Vec<u8>> {
    if packet.len() > 256 || !SESSION_PORTS.contains(&port) {
        return None;
    }
    let request: Challenge = serde_json::from_slice(packet).ok()?;
    if request.protocol != PROTOCOL
        || request.nonce.len() != 32
        || !request.nonce.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let public = hex::encode(key.verifying_key().to_encoded_point(false).as_bytes());
    let id = support_id(key.verifying_key().to_encoded_point(false).as_bytes());
    if request.target != "*" && request.target != id {
        return None;
    }
    let signature: Signature =
        key.sign(signed_payload(&request.nonce, &id, port, &public, personal).as_bytes());
    serde_json::to_vec(&Reply {
        protocol: PROTOCOL.into(),
        nonce: request.nonce,
        support_id: id,
        port,
        public_key: public,
        personal,
        signature: hex::encode(signature.to_bytes()),
    })
    .ok()
    .filter(|out| out.len() <= MAX_REPLY)
}

#[derive(Clone, Debug)]
pub struct LocatedHost {
    pub address: SocketAddr,
    pub support_id: String,
    pub identity_sec1: Vec<u8>,
    pub fingerprint: String,
    pub personal: bool,
}

fn verify(packet: &[u8], nonce: &str, target: &Target, peer: SocketAddr) -> Option<LocatedHost> {
    if packet.len() > MAX_REPLY {
        return None;
    }
    let reply: Reply = serde_json::from_slice(packet).ok()?;
    if reply.protocol != PROTOCOL || reply.nonce != nonce || !SESSION_PORTS.contains(&reply.port) {
        return None;
    }
    let IpAddr::V4(ip) = peer.ip() else {
        return None;
    };
    if !is_lan_address(ip) {
        return None;
    }
    if let Target::Ip(expected) = target {
        if *expected != ip {
            return None;
        }
    }
    if let Target::SupportId(id) = target {
        if id != &reply.support_id {
            return None;
        }
    }
    let pubkey = hex::decode(&reply.public_key).ok()?;
    if pubkey.len() != 97 || pubkey.first() != Some(&4) || support_id(&pubkey) != reply.support_id {
        return None;
    }
    let verifying_key = VerifyingKey::from_sec1_bytes(&pubkey).ok()?;
    let signature_bytes = hex::decode(&reply.signature).ok()?;
    let sig = Signature::from_slice(&signature_bytes).ok()?;
    verifying_key
        .verify(
            signed_payload(
                nonce,
                &reply.support_id,
                reply.port,
                &reply.public_key,
                reply.personal,
            )
            .as_bytes(),
            &sig,
        )
        .ok()?;
    Some(LocatedHost {
        address: SocketAddr::new(peer.ip(), reply.port),
        support_id: reply.support_id,
        fingerprint: fingerprint(&pubkey),
        identity_sec1: pubkey,
        personal: reply.personal,
    })
}

/// A UDP response is only a DISCOVERY hint, never a trusted host credential.
/// Client must verify the displayed fingerprint out-of-band before connecting.
/// Ports scanned are a fixed eight-port AEGIS-only range, never 1..65535.
pub fn discover(target: &Target) -> io::Result<LocatedHost> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_read_timeout(Some(Duration::from_millis(180)))?;
    if matches!(target, Target::SupportId(_)) {
        socket.set_broadcast(true)?;
    }
    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    let nonce = hex::encode(random);
    let bytes = challenge(target, &nonce);
    let destination = match target {
        Target::Ip(ip) => *ip,
        Target::SupportId(_) => Ipv4Addr::BROADCAST,
    };
    for port in SESSION_PORTS {
        let _ = socket.send_to(&bytes, (destination, port));
    }
    let deadline = Instant::now() + LOOKUP_DEADLINE;
    let mut retry = Some(Instant::now() + Duration::from_millis(540));
    let mut packet = [0u8; MAX_REPLY + 1];
    while Instant::now() < deadline {
        if retry.is_some_and(|t| Instant::now() >= t) {
            retry = None;
            for port in SESSION_PORTS {
                let _ = socket.send_to(&bytes, (destination, port));
            }
        }
        match socket.recv_from(&mut packet) {
            Ok((count, from)) => {
                if let Some(found) = verify(&packet[..count], &nonce, target, from) {
                    return Ok(found);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        // Windows may surface a closed UDP port before the
                        // signed answer arrives from the actual invitation.
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound,
        "No signed AEGIS LAN endpoint responded on UDP ports 34920-34927; check subnet and firewall"))
}

/// Bind the interactive host to a specific private interface, never 0.0.0.0.
/// No Windows firewall or listener is installed by default.
pub fn choose_private_interface() -> io::Result<Ipv4Addr> {
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    udp.connect((Ipv4Addr::new(192, 0, 2, 1), 9))?;
    match udp.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_private() && is_lan_address(ip) => Ok(ip),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "No private IPv4 default-route interface detected; LAN sharing not started",
        )),
    }
}

pub fn bind_attended(ip: Ipv4Addr) -> io::Result<(TcpListener, UdpSocket, u16)> {
    if !ip.is_private() || !is_lan_address(ip) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Private IPv4 bind required",
        ));
    }
    for port in SESSION_PORTS {
        if let Ok(tcp) = TcpListener::bind((ip, port)) {
            // Broadcast Support IDs must be received across adapters. This
            // wildcard is discovery-only, never the TCP desktop listener.
            if let Ok(udp) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
                udp.set_read_timeout(Some(Duration::from_millis(150)))?;
                return Ok((tcp, udp, port));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "No free paired TCP/UDP AEGIS LAN port (34920-34927)",
    ))
}

/// Only a route/egress hint. TCP 443 alone cannot establish coordinator identity.
pub fn probe_internet_egress() -> &'static str {
    use std::net::{TcpStream, ToSocketAddrs};
    let Ok(addresses) = "www.microsoft.com:443".to_socket_addrs() else {
        return "DNS unavailable; use LAN IP";
    };
    for address in addresses.take(2) {
        if TcpStream::connect_timeout(&address, Duration::from_millis(800)).is_ok() {
            return "Internet TCP egress detected; cloud coordinator not configured";
        }
    }
    "Internet TCP egress unavailable; use LAN IP"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spaced_ids_and_codes_require_four_exact_groups() {
        assert_eq!(
            parse_target("1234 5678 9012 3456"),
            parse_target("1234-5678-9012-3456")
        );
        assert_eq!(
            pairing_secret("abcd efgh jklm npqr"),
            pairing_secret("ABCD-EFGH-JKLM-NPQR")
        );
        assert!(valid_code_format("abcd efgh jklm npqr"));
        for bad in [
            "1234 5678-9012 3456",
            "1234  5678 9012 3456",
            "1234 5678 9012 3456 extra",
            "1234\t5678 9012 3456",
            "1234 567 89012 3456",
        ] {
            assert!(parse_target(bad).is_err());
            assert!(!valid_code_format(bad));
        }
    }
    #[test]
    fn grouped_values_require_exact_segments_and_safe_display() {
        assert!(parse_target("1234-56-7890123456").is_err());
        assert!(parse_target("-1234567890123456").is_err());
        assert!(pairing_secret("ABCD--EFGH-JKLM-NPQR").is_err());
        assert_eq!(
            pairing_secret("abcd-efgh-jklm-npqr"),
            pairing_secret("ABCDEFGHJKLMNPQR")
        );
        let unicode = "123€1234567890";
        assert_eq!(display_id(unicode), unicode);
    }
    #[test]
    fn target_requires_no_port_and_rejects_public_and_injection() {
        assert_eq!(
            parse_target("192.168.10.2").unwrap(),
            Target::Ip("192.168.10.2".parse().unwrap())
        );
        assert!(matches!(
            parse_target("1234-5678-9012-3456"),
            Ok(Target::SupportId(_))
        ));
        for bad in [
            "8.8.8.8",
            "127.0.0.1",
            "192.168.1.2:34920",
            "127.0.0.1:34918",
            "192.168.1.2/24",
            "001",
            "abc",
            "192.168.1.2 localhost",
            "",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn signed_response_is_nonce_and_identity_bound() {
        let key = SigningKey::random(&mut OsRng);
        let public = key.verifying_key().to_encoded_point(false);
        let id = support_id(public.as_bytes());
        let target = Target::SupportId(id.clone());
        let nonce = "11".repeat(16);
        let reply = answer(&challenge(&target, &nonce), &key, 34924).unwrap();
        let peer: SocketAddr = "192.168.3.4:34924".parse().unwrap();
        assert!(verify(&reply, &nonce, &target, peer).is_some());
        assert!(verify(&reply, &"22".repeat(16), &target, peer).is_none());
        assert!(verify(&reply, &nonce, &target, "8.8.8.8:34924".parse().unwrap()).is_none());
        assert!(verify(&reply, &nonce, &Target::SupportId("0".repeat(16)), peer).is_none());
        assert!(answer(
            &challenge(&Target::SupportId("0".repeat(16)), &nonce),
            &key,
            34924
        )
        .is_none());
        assert!(answer(&challenge(&target, &nonce), &key, 1).is_none());
        let mut tampered = reply.clone();
        let ix = tampered.iter().position(|&b| b == b'1').unwrap();
        tampered[ix] = b'2';
        assert!(verify(&tampered, &nonce, &target, peer).is_none());
    }
    #[test]
    fn pairing_code_is_random_and_normalized() {
        let code = new_one_time_code();
        assert_eq!(code.len(), 19);
        let secret = pairing_secret(&code).unwrap();
        assert_eq!(secret.len(), 64);
        assert_eq!(
            secret,
            pairing_secret(&code.to_lowercase().replace('-', "")).unwrap()
        );
        assert!(pairing_secret("AAAA-AAAA").is_err());
        assert_ne!(pairing_secret(&new_one_time_code()).unwrap(), secret);
    }
    #[test]
    fn cannot_bind_wildcard_or_public_interface() {
        assert!(bind_attended(Ipv4Addr::UNSPECIFIED).is_err());
        assert!(bind_attended("8.8.8.8".parse().unwrap()).is_err());
    }

    #[test]
    fn signed_personal_discovery_cannot_be_downgraded() {
        let target = Target::Ip("192.168.10.10".parse().unwrap());
        let nonce = "ac".repeat(16);
        let req = challenge(&target, &nonce);
        let peer = "192.168.10.10:23543".parse().unwrap();
        let key = SigningKey::random(&mut OsRng);
        let packet = answer_personal(&req, &key, *SESSION_PORTS.start()).unwrap();
        assert!(verify(&packet, &nonce, &target, peer).unwrap().personal);
        let mut reply: Reply = serde_json::from_slice(&packet).unwrap();
        reply.personal = false;
        assert!(verify(&serde_json::to_vec(&reply).unwrap(), &nonce, &target, peer).is_none());
    }
}
