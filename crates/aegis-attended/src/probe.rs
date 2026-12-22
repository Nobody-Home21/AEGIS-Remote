//! A user-initiated encrypted loopback check. Test patterns only. The listener
//! is ephemeral, accepts a single local peer, and cannot capture or apply input.
use super::*;
use aegis_host_engine::RawDesktop;

struct Pattern(u8);
impl CaptureBackend for Pattern {
    fn capture_native(&mut self) -> Option<Result<RawDesktop, HostError>> {
        let mut rgba = vec![245; 384 * 192 * 4];
        if self.0 >= 2 {
            rgba[(11 * 384 + 7) * 4] = 49
        }
        if self.0 >= 3 {
            rgba[(7 * 384 + 9) * 4] = 11;
            rgba[(190 * 384 + 383) * 4 + 2] = 17;
        }
        self.0 += 1;
        Some(Ok(RawDesktop {
            width: 384,
            height: 192,
            rgba,
        }))
    }
    fn capture_png(&mut self) -> Result<(u32, u32, Vec<u8>), HostError> {
        Err(HostError::CaptureFailure)
    }
}

pub fn check_local_transport() -> io::Result<Duration> {
    let start = Instant::now();
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let identity = SigningKey::random(&mut OsRng);
    let secret = new_pairing_secret();
    let options = ClientOptions {
        address: socket.local_addr()?,
        host_identity_sec1: identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        context: Context {
            tenant: "selfcheck".into(),
            endpoint: "local".into(),
            technician: "fixture".into(),
            grant_id: pairing_verifier(&secret),
        },
        pairing_secret: secret.clone(),
    };
    let permit = LocalHostPermit {
        tenant: "selfcheck".into(),
        device: "local".into(),
        technician: "fixture".into(),
        pairing_secret: secret,
        consent: Consent::ViewOnly,
        expires: start + Duration::from_secs(10),
    };
    let stop = StopSignal::default();
    let signal = stop.clone();
    let host = thread::Builder::new()
        .name("aegis-local-check".into())
        .spawn(move || {
            serve_one_with_stop(
                &socket,
                &identity,
                permit,
                Pattern(0),
                NoInput,
                SyntheticDesktop,
                signal,
            )
        })?;
    let result = inspect(options, &stop);
    if result.is_err() {
        stop.cancel();
    }
    let joined = host
        .join()
        .map_err(|_| invalid("local test worker failed"))?;
    result?;
    let totals = joined?;
    if totals.frames != 6 || totals.input_commands != 0 {
        return Err(invalid("unexpected local check totals"));
    }
    Ok(start.elapsed())
}
fn inspect(options: ClientOptions, stop: &StopSignal) -> io::Result<()> {
    let mut client = AttendedClient::connect(options)?;
    if client.mode() != Consent::ViewOnly || !client.negotiate_updates()? {
        return Err(invalid("local negotiation failed"));
    }
    client.conversation().send("check").map_err(invalid)?;
    if !matches!(
        client.refresh()?.frame,
        RefreshFrame::Png {
            base: 0,
            index: 1,
            rect: [0, 0, 384, 192],
            ..
        }
    ) || !stop
        .conversation()
        .take()
        .is_some_and(|m| m.as_str() == "check")
        || !matches!(
            client.refresh()?.frame,
            RefreshFrame::Unchanged { base: 1, index: 2 }
        )
        || !matches!(
            client.refresh()?.frame,
            RefreshFrame::Png {
                base: 2,
                index: 3,
                rect: [7, 11, 1, 1],
                ..
            }
        )
    {
        return Err(invalid("image or message check failed"));
    }
    if !client.conversation().supports_regions()
        || !matches!(client.refresh()?.frame,RefreshFrame::Regions{
        base:3,index:4,width:384,height:192,parts
    } if parts.len()==2 && parts[0].rect==[9,7,1,1] && parts[1].rect==[383,190,1,1])
    {
        return Err(invalid("local multi-region check failed"));
    }
    client.request_full_image();
    if !matches!(
        client.refresh()?.frame,
        RefreshFrame::Png {
            base: 0,
            index: 5,
            ..
        }
    ) {
        return Err(invalid("local image refresh failed"));
    }
    stop.pause_sharing();
    if !matches!(client.refresh()?.frame, RefreshFrame::Paused) {
        return Err(invalid("local pause check failed"));
    }
    let sender = client.conversation();
    let receiver = stop.conversation();
    let generation = sender
        .files()
        .generation()
        .ok_or_else(|| invalid("local file handoff unavailable"))?;
    let fixture = zeroize::Zeroizing::new(vec![b'*'; 33 * 1024]);
    sender
        .files()
        .offer(generation, "Check.txt".into(), fixture.clone())
        .map_err(invalid)?;
    let _ = client.refresh()?;
    let item = receiver
        .files()
        .status()
        .progress
        .ok_or_else(|| invalid("local offer missing"))?;
    if item.phase != transfer::Phase::Offered || receiver.files().verified(item.id).is_some() {
        return Err(invalid("local approval guard failed"));
    }
    receiver.files().accept(item.id);
    for _ in 0..3 {
        let _ = client.refresh()?;
    }
    if receiver.files().verified(item.id).as_ref() != Some(&fixture) {
        return Err(invalid("local file checksum check failed"));
    }
    stop.resume_view_only();
    if receiver.files().verified(item.id).is_some() {
        return Err(invalid("local transfer did not clear"));
    }
    if !matches!(
        client.refresh()?.frame,
        RefreshFrame::Png {
            base: 0,
            index: 6,
            ..
        }
    ) {
        return Err(invalid("local resume check failed"));
    }
    client.disconnect()
}
#[cfg(test)]
mod tests {
    #[test]
    fn packaged_diagnostic_roundtrip() {
        assert!(super::check_local_transport().unwrap() < super::Duration::from_secs(10));
    }
}
