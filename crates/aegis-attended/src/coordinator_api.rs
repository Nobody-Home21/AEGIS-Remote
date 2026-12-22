//! Strict, loopback-only M17 laboratory coordinator HTTP client. No TLS,
//! redirects, proxies, token refresh or cloud networking are implied.
//! Never pass bearer tokens to an RFC1918 address or unauthenticated relay.
use aegis_authorization::SignedGrant;
use aegis_crypto::ClientHello;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

const MAX_RESPONSE: usize = 16 * 1024;
const MAX_BODY: usize = 8192;
fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Request exactly one signed pending-session grant using an already obtained
/// IdP JWT. The caller must obtain that credential from a trusted IdP flow.
/// This helper is not OAuth: it only sends tokens to a *loopback* coordinator.
pub fn request_grant_loopback(
    address: SocketAddr,
    session_id: &str,
    jwt: &str,
    hello: &ClientHello,
) -> io::Result<SignedGrant> {
    if !address.ip().is_loopback()
        || address.port() == 0
        || session_id.len() != 36
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
        || jwt.len() < 16
        || jwt.len() > 16_384
        || jwt.split('.').count() != 3
        || !jwt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(bad(
            "invalid loopback coordinator address, session id or JWT",
        ));
    }
    let body = serde_json::to_vec(&serde_json::json!({"client_hello":hello}))
        .map_err(|_| bad("grant request serialization failed"))?;
    if body.len() > MAX_BODY {
        return Err(bad("grant request too large"));
    }
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(4))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request=format!("POST /v1/sessions/{session_id}/grant HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {jwt}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
    stream.write_all(request.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    let mut response = Vec::new();
    stream
        .take((MAX_RESPONSE + 1) as u64)
        .read_to_end(&mut response)?;
    if response.len() > MAX_RESPONSE {
        return Err(bad("coordinator response exceeded hard limit"));
    }
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("coordinator response lacks HTTP headers"))?;
    let headers = std::str::from_utf8(&response[..split])
        .map_err(|_| bad("non-UTF8 HTTP response headers"))?;
    if !headers
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("HTTP/1.1 201 ") || line.starts_with("HTTP/1.0 201 "))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "coordinator did not authorize signed grant issuance",
        ));
    }
    let mut length = None;
    for line in headers.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                if length.is_some() {
                    return Err(bad("duplicate content-length"));
                }
                length = Some(
                    v.trim()
                        .parse::<usize>()
                        .map_err(|_| bad("invalid content length"))?,
                );
            }
            if k.eq_ignore_ascii_case("transfer-encoding") {
                return Err(bad("chunked grant responses not supported in lab client"));
            }
        }
    }
    let payload = &response[split + 4..];
    if length != Some(payload.len()) || payload.len() > MAX_BODY {
        return Err(bad("grant payload size mismatch"));
    }
    serde_json::from_slice::<SignedGrant>(payload)
        .map_err(|_| bad("coordinator returned malformed signed grant"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_offhost_jwt_leakage_and_crlf_injection() {
        let hello = ClientHello {
            version: 1,
            suite: "test".into(),
            context: aegis_crypto::Context {
                tenant: "t".into(),
                endpoint: "e".into(),
                technician: "u".into(),
                grant_id: "a".repeat(96),
            },
            p384_public: vec![],
            kem_public: vec![],
            nonce: [1; 32],
        };
        let token = "eyJ0eXAiOiJKV1QifQ.e30.c2lnbmF0dXJl";
        assert!(request_grant_loopback(
            "10.20.30.40:443".parse().unwrap(),
            "01234567-89ab-cdef-0123-456789abcdef",
            token,
            &hello
        )
        .is_err());
        assert!(request_grant_loopback(
            "127.0.0.1:8000".parse().unwrap(),
            "01234567-89ab-cdef-0123-456789abcdef",
            &format!("{token}\r\nEvil:yes"),
            &hello
        )
        .is_err());
    }
}
