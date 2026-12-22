//! Interactive, enrolled Rust-to-Rust Hub connector. Operator consent stays
//! local; the Hub never receives the one-time attended pairing code.
use aegis_hub::client::{bridge_listener, Client};
use aegis_hub::model::{valid_request_id, valid_support_id, SessionPhase};
use anyhow::{bail, ensure, Context, Result};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

fn argument(args: &[String], flag: &str) -> Result<String> {
    let pos = args
        .iter()
        .position(|a| a == flag)
        .with_context(|| format!("missing {flag}"))?;
    args.get(pos + 1)
        .cloned()
        .with_context(|| format!("missing value for {flag}"))
}
fn optional(args: &[String], flag: &str, default: &str) -> String {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| default.to_owned())
}
fn confirm(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    let count = io::stdin().read_line(&mut line)?;
    ensure!(
        count != 0,
        "interactive console unavailable; denying approval"
    );
    Ok(line.trim().to_owned())
}
fn foreground_endpoint(value: &str) -> Result<SocketAddr> {
    let address: SocketAddr = value.parse()?;
    ensure!(
        matches!(address.ip(), IpAddr::V4(ip) if aegis_lan::is_lan_address(ip)),
        "Host must be a private IPv4 endpoint"
    );
    ensure!(
        aegis_lan::SESSION_PORTS.contains(&address.port()),
        "Host attended ports are 34920-34927"
    );
    Ok(address)
}

async fn host(client: &Client, forward: &str) -> Result<()> {
    let address = foreground_endpoint(forward)?;
    let identity = client.identity().await?;
    ensure!(
        identity.role == "host",
        "an enrolled Host certificate is required"
    );
    println!(
        "AEGIS Rust Hub Host: {} | permanent Support ID {}",
        identity.alias, identity.support_id
    );
    println!("Start attended LAN sharing in the foreground AEGIS Host UI. Press Ctrl+C to stop.");
    let mut seen = std::collections::HashSet::new();
    // Announce immediately so a technician does not mistake startup for offline.
    client
        .heartbeat()
        .await
        .context("initial Host heartbeat required")?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_secs(4)) => {}
        }
        if let Err(e) = client.heartbeat().await {
            eprintln!("Heartbeat: {e}");
        }
        let requests = match client.pending().await {
            Ok(s) => s,
            Err(err) => {
                eprintln!("Pending poll: {err}");
                continue;
            }
        };
        for s in requests {
            if s.web_client {
                let _ = client.decide(&s.id, false, false, "").await;
                continue;
            }
            if !seen.insert(s.id.clone()) {
                continue;
            }
            println!(
                "Support request: {} | technician certificate pin: {} | control: {}",
                s.id, s.technician_key, s.requested_control
            );
            // This AEGIS LAN verification is independent of the Hub. Its
            // signed reply must match the foreground endpoint selected here.
            let target = match address.ip() {
                IpAddr::V4(ip) => aegis_lan::Target::Ip(ip),
                _ => bail!("private IPv4 required"),
            };
            let invitation =
                match tokio::task::spawn_blocking(move || aegis_lan::discover(&target)).await {
                    Ok(Ok(invitation)) => invitation,
                    Ok(Err(error)) => {
                        eprintln!("Signed local invitation unavailable: {error}; denying");
                        let _ = client.decide(&s.id, false, false, "").await;
                        continue;
                    }
                    Err(error) => {
                        eprintln!("Signed LAN verification task failed: {error}; denying");
                        let _ = client.decide(&s.id, false, false, "").await;
                        continue;
                    }
                };
            if invitation.address != address {
                eprintln!("Signed local invitation is on another port; denying");
                let _ = client.decide(&s.id, false, false, "").await;
                continue;
            }
            println!(
                "Signed LAN invitation: {} | fingerprint {}",
                invitation.support_id, invitation.fingerprint
            );
            let fingerprint = confirm("Enter fingerprint visible on the Host sharing window: ")?;
            if !fingerprint.eq_ignore_ascii_case(&invitation.fingerprint) {
                let _ = client.decide(&s.id, false, false, "").await;
                eprintln!("Fingerprint mismatch; request DENIED");
                continue;
            }
            let answer =
                confirm("Type APPROVE VIEW, APPROVE CONTROL, or DENY: ")?.to_ascii_uppercase();
            let approve = answer == "APPROVE VIEW" || answer == "APPROVE CONTROL";
            let control = answer == "APPROVE CONTROL";
            if control && !s.requested_control {
                eprintln!("Scope escalation refused");
                let _ = client.decide(&s.id, false, false, "").await;
                continue;
            }
            let pubkey = if approve {
                hex::encode(&invitation.identity_sec1)
            } else {
                String::new()
            };
            let approved = client.decide(&s.id, approve, control, &pubkey).await?;
            if !approve {
                println!("Denied: {}", approved.id);
                continue;
            }
            println!("TRANSPORT ONLY approved. Inner AEGIS encrypted attended engine required.");
            // Do not consume the one-shot local Host accept until the viewer
            // sends its actual inner encrypted ClientHello via the Hub relay.
            if let Err(err) = client.relay_host_deferred(&s.id, address).await {
                eprintln!("Relay disconnected: {err}");
            }
            let _ = client.revoke(&s.id).await;
        }
    }
    let _ = client.offline().await;
    Ok(())
}

async fn technician(client: &Client, support: &str, control: bool, listen: &str) -> Result<()> {
    ensure!(
        valid_support_id(support),
        "enter an enrolled 16-digit Support ID"
    );
    ensure!(
        client.identity().await?.role == "technician",
        "enrolled technician certificate required"
    );
    let session = client.request(support, control).await?;
    println!("Request {} awaiting explicit Host approval", session.id);
    let result = async {
        let approved = loop {
            let item = client.session(&session.id).await?;
            match item.phase {
                SessionPhase::Pending if item.expires_at <= chrono::Utc::now() => {
                    bail!("Host did not approve before request expiry");
                }
                SessionPhase::Pending => tokio::time::sleep(Duration::from_secs(2)).await,
                SessionPhase::HostApprovedTransportOnly => break item,
                _ => bail!("session declined, revoked or expired: {:?}", item.phase),
            }
        };
        ensure!(!approved.attended_public_key.is_empty(), "Host attended identity not bound");
        println!("HOST fingerprint (confirm independently with Host user): {}", approved.attended_fingerprint);
        println!("HOST SEC1 IDENTITY: {}", approved.attended_public_key);
        println!("One-time pairing code must be requested directly from Host and entered into the Rust attended viewer, never pasted into the Hub.");
        println!("Open AEGIS attended viewer with loopback bridge {listen}; TCP listener accepts only locally.");
        bridge_listener(client, &session.id, listen).await
    }.await;
    let _ = client.revoke(&session.id).await;
    result
}

// M54: guarded end-to-end *signaling and bridge orchestration*. This remains a
// foreground LAB workflow. The Host must approve every request, and the inner
// attended viewer/Host still verify the independent E2EE identity and consent.
// No password, unattended, or browser media authorization is introduced here.
#[cfg(feature = "experimental-managed-relay")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct ManagedIntent {
    id: String,
    request_id: String,
    requester: String,
    target: String,
    scope: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(feature = "experimental-managed-relay")]
fn managed_identity(
    config_path: &Path,
    controller: bool,
) -> Result<aegis_hub::managed_client::ManagedClientConfig> {
    let cfg: aegis_hub::managed_client::ManagedClientConfig =
        aegis_hub::ledger::strict_json(&aegis_hub::ledger::private_read(config_path, 8192)?)?;
    ensure!(
        valid_support_id(&cfg.device_id),
        "invalid enrolled Support ID"
    );
    ensure!(
        if controller {
            cfg.edition == "full"
        } else {
            matches!(cfg.edition.as_str(), "host" | "full")
        },
        "managed LAB workflow requires the correct enrolled edition"
    );
    Ok(cfg)
}

#[cfg(feature = "experimental-managed-relay")]
fn managed_loopback(address: &str, host: bool) -> Result<SocketAddr> {
    let endpoint: SocketAddr = address.parse()?;
    ensure!(
        endpoint.ip().is_loopback() && endpoint.port() != 0,
        "managed bridge endpoint must be loopback-only and use a real port"
    );
    if host {
        ensure!(
            aegis_lan::SESSION_PORTS.contains(&endpoint.port()),
            "Host attended engine must use an approved local port"
        );
    }
    Ok(endpoint)
}

#[cfg(feature = "experimental-managed-relay")]
fn managed_text<'a>(value: &'a serde_json::Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("managed response lacks {key}"))
}

#[cfg(feature = "experimental-managed-relay")]
fn managed_intent(value: &serde_json::Value) -> Result<ManagedIntent> {
    let id = managed_text(value, "id")?;
    let request_id = managed_text(value, "request_id")?;
    let requester = managed_text(value, "requester_id")?;
    let target = managed_text(value, "target_id")?;
    let scope = managed_text(value, "scope")?;
    ensure!(
        valid_request_id(id)
            && valid_request_id(request_id)
            && valid_support_id(requester)
            && valid_support_id(target)
            && requester != target
            && matches!(scope, "view" | "pointer")
            && managed_text(value, "access_mode")? == "attended"
            && value
                .get("endpoint_password_checked")
                .and_then(serde_json::Value::as_bool)
                == Some(false)
            && value
                .get("remote_control_authorized")
                .and_then(serde_json::Value::as_bool)
                == Some(false),
        "managed intent has invalid identity, scope or authentication mode"
    );
    let expires_at = chrono::DateTime::parse_from_rfc3339(managed_text(value, "expires_at")?)?
        .with_timezone(&chrono::Utc);
    ensure!(
        expires_at > chrono::Utc::now(),
        "managed request already expired"
    );
    Ok(ManagedIntent {
        id: id.to_owned(),
        request_id: request_id.to_owned(),
        requester: requester.to_owned(),
        target: target.to_owned(),
        scope: scope.to_owned(),
        expires_at,
    })
}

#[cfg(feature = "experimental-managed-relay")]
fn same_managed_intent(a: &ManagedIntent, b: &ManagedIntent) -> bool {
    a == b
}

#[cfg(feature = "experimental-managed-relay")]
fn request_inner_tag(intent: &ManagedIntent, tenant: &str) -> Result<String> {
    aegis_hub::managed_relay::managed_inner_binding(
        tenant,
        &intent.id,
        &intent.request_id,
        &intent.requester,
        &intent.target,
        &intent.scope,
        &intent.expires_at.to_rfc3339(),
    )
}

#[cfg(feature = "experimental-managed-relay")]
async fn managed_controller_workflow(
    config: &Path,
    support: &str,
    pointer: bool,
    listen: &str,
    viewer: Option<(&Path, &str)>,
) -> Result<()> {
    let me = managed_identity(config, true)?;
    ensure!(
        valid_support_id(support)
            && support != me.device_id
            && !me.tenant_id.is_empty()
            && me.tenant_id.len() <= 128
            && me
                .tenant_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "target must be a separate enrolled Support ID under a valid tenant"
    );
    managed_loopback(listen, false)?;
    let (path, pin) = viewer.context(
        "M57 managed attended media requires a locally SHA-256-pinned native GUI viewer",
    )?;
    ensure!(
        matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("aegis-viewer-lab" | "aegis-viewer-lab.exe")
        ),
        "only the request-bound foreground GUI is permitted for M57 managed sessions"
    );
    aegis_hub::managed_relay::validate_attended_viewer(path, pin)?;
    // Refresh signed presence before creating a request so the subsequent
    // relay may attach without depending on any other foreground command.
    aegis_hub::managed_client::heartbeat(config).await?;
    let submitted = aegis_hub::managed_client::request_attended(config, support, pointer).await?;
    let intent = managed_intent(&submitted)?;
    ensure!(
        intent.requester == me.device_id
            && intent.target == support
            && intent.scope == if pointer { "pointer" } else { "view" },
        "Hub returned a different managed request identity or permission"
    );
    // TLS-verified managed intent is independently used on both endpoints
    // to derive the exact inner E2EE context. This is NOT a bearer grant.
    let inner_tag = request_inner_tag(&intent, &me.tenant_id)?;
    println!(
        "Request {} submitted. Host must explicitly approve {} access.",
        intent.id, intent.scope
    );
    println!("Inner attended viewer must verify the Host key, one-time code, and local consent.");

    // M55: signed presence now continues through the *approval wait*, not
    // only after a WebSocket is attached. Ctrl+C still cancels the request.
    let result = aegis_hub::managed_relay::with_verified_presence(config, async {
        tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("operator cancelled managed session")),
        outcome = async {
            // Never let transient control-plane errors silently turn into
            // approval. Three consecutive failures abort this attempt.
            let mut failures = 0_u8;
            loop {
                ensure!(chrono::Utc::now() + chrono::Duration::seconds(7) < intent.expires_at,
                    "managed session approval/join window expired");
                match aegis_hub::managed_client::attended_status(config, &intent.id).await {
                    Ok(status) => {
                        let observed = managed_intent(&status)?;
                        ensure!(same_managed_intent(&observed, &intent),
                            "managed request identity, scope or expiry changed");
                        failures = 0;
                        match status.get("phase").and_then(serde_json::Value::as_str) {
                            Some("pending") => {},
                            Some("consented_transport_only") => break,
                            _ => anyhow::bail!("Host declined, cancelled, or request expired"),
                        }
                    }
                    Err(error) => {
                        failures = failures.saturating_add(1);
                        if failures >= 3 {
                            return Err(error.context("three consecutive status failures"));
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            println!("Host approval received. Local encrypted viewer bridge: {listen}");
            aegis_hub::managed_relay::controller_verified_viewer_under_presence(
                config, &intent.id, listen, path, pin, &intent.scope,
                &me.tenant_id, &intent.target, &inner_tag).await
        } => outcome,
        }
    })
    .await;
    // Cancellation is best-effort; the server additionally detects socket
    // teardown and marks consumed sessions final. Never claim it succeeded.
    if let Err(error) = aegis_hub::managed_client::cancel_attended(config, &intent.id).await {
        eprintln!("Managed request cleanup could not be confirmed: {error}");
    }
    result
}

#[cfg(feature = "experimental-managed-relay")]
async fn managed_foreground_approval(prompt: String) -> Result<String> {
    // Do not run std::io::stdin().read_line() on the Tokio executor: a slow
    // human prompt can starve the signed presence watchdog and Ctrl+C.
    // A plain OS thread is intentionally detached on cancellation so Tokio's
    // runtime shutdown cannot wait indefinitely for a blocked stdin read.
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("aegis-attended-consent".into())
        .spawn(move || {
            let _ = sender.send(confirm(&prompt));
        })?;
    receiver
        .await
        .context("foreground consent reader terminated")?
}

#[cfg(feature = "experimental-managed-relay")]
async fn managed_host_workflow(config: &Path, forward: &str) -> Result<()> {
    let me = managed_identity(config, false)?;
    managed_loopback(forward, true)?;
    aegis_hub::managed_client::heartbeat(config).await?;
    let mut seen = std::collections::HashMap::<String, tokio::time::Instant>::new();
    println!(
        "Foreground attended LAB host {}, forwarding ONLY to {forward}.",
        me.device_id
    );
    println!("Keep the independently authenticated Host sharing window open; Ctrl+C ends serving.");
    // M55: continuous signed renewal, even while an operator is reviewing a
    // foreground request. A single failed pending-poll must not kill serving.
    aegis_hub::managed_relay::with_verified_presence(config, async {
    let mut poll_failures = 0_u8;
    loop {
        tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(3)) => {},
        }
        seen.retain(|_, seen_at| seen_at.elapsed() < Duration::from_secs(180));
        let response = match aegis_hub::managed_client::pending_attended(config).await {
            Ok(value) => { poll_failures = 0; value }
            Err(error) => {
                poll_failures = poll_failures.saturating_add(1);
                if poll_failures >= 5 {
                    return Err(error.context("five consecutive signed pending-poll failures"));
                }
                eprintln!("Managed request poll failed ({poll_failures}/5); retrying");
                continue;
            }
        };
        let requests = response.get("requests").and_then(serde_json::Value::as_array)
            .context("managed pending response lacks requests array")?;
        ensure!(requests.len() <= 20, "unexpected oversized pending response");
        for item in requests {
            // Full endpoints can also receive password-mode *signaling*.
            // Those requests are not eligible for this attended media path;
            // skipping them prevents a password request from terminating the
            // foreground attended Host poller.
            if item.get("access_mode").and_then(serde_json::Value::as_str) != Some("attended") {
                continue;
            }
            let intent = managed_intent(item)?;
            ensure!(intent.target == me.device_id,
                "signed pending response contains another target identity");
            ensure!(item.get("phase").and_then(serde_json::Value::as_str) == Some("pending"),
                "non-pending request in pending inventory");
            if seen.insert(intent.id.clone(), tokio::time::Instant::now()).is_some() {
                continue;
            }
            println!("\nRequest {} from {} scope {} expires {}",
                intent.id, intent.requester, intent.scope, intent.expires_at);
            let inner_tag = request_inner_tag(&intent, &me.tenant_id)?;
            println!("M57 inner E2EE binding is request-specific (NOT a credential): {inner_tag}");
            println!("AFTER approving this request, start the foreground Windows attended Host in a separate console using:");
            println!("  aegis-attended-lab --host-windows-managed-port {} {} {} {} {}",
                managed_loopback(forward, true)?.port(), intent.scope,
                me.tenant_id, intent.target, inner_tag);
            println!("That local Host still requires an independent APPROVE VIEW/CONTROL and a one-time pairing code. Never supply a binding from a different request.");
            let expected = format!("APPROVE {}", intent.id);
            // This is a JOIN deadline, not an active-session time limit.
            // On timeout exit the foreground workflow: the detached stdin
            // reader must not compete with a later request's consent prompt.
            let remaining = (intent.expires_at - chrono::Utc::now())
                .to_std().unwrap_or_default();
            if remaining <= Duration::from_secs(12) {
                let _ = aegis_hub::managed_client::decide_attended(config, &intent.id, false).await;
                continue;
            }
            let answer = tokio::select! {
                biased;
                _ = tokio::time::sleep(remaining - Duration::from_secs(12)) => {
                    let _ = aegis_hub::managed_client::decide_attended(config, &intent.id, false).await;
                    anyhow::bail!("approval window elapsed; restart foreground Host before another request");
                },
                _ = tokio::signal::ctrl_c() => {
                    let _ = aegis_hub::managed_client::decide_attended(config, &intent.id, false).await;
                    return Ok(());
                }
                response = managed_foreground_approval(
                    format!("Type '{expected}' for signaling consent; any other input DENIES: ")) => response?,
            };
            let approve = answer == expected;
            if approve {
                // Re-fetch the exact signed request after the human prompt.
                // Consent to stale or substituted requests MUST fail closed.
                aegis_hub::managed_client::heartbeat(config).await?;
                ensure!(chrono::Utc::now() + chrono::Duration::seconds(12) < intent.expires_at,
                    "insufficient attended join time after operator consent");
                let current = aegis_hub::managed_client::attended_status(config, &intent.id).await?;
                ensure!(same_managed_intent(&intent, &managed_intent(&current)?) &&
                    current.get("phase").and_then(serde_json::Value::as_str) == Some("pending"),
                    "request changed during foreground approval");
            }
            let decision = aegis_hub::managed_client::decide_attended(config, &intent.id, approve).await?;
            if !approve {
                println!("Denied request {}", intent.id);
                continue;
            }
            ensure!(same_managed_intent(&intent, &managed_intent(&decision)?) &&
                decision.get("phase").and_then(serde_json::Value::as_str) == Some("consented_transport_only"),
                "approval response did not bind the exact attended intent");
            println!("Signed consent recorded. Waiting for an independently authenticated E2EE ClientHello.");
            let outcome = tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => {
                    let _ = aegis_hub::managed_client::cancel_attended(config, &intent.id).await;
                    return Ok(());
                },
                result = aegis_hub::managed_relay::host_under_presence(config, &intent.id, forward) => result,
            };
            if let Err(error) = aegis_hub::managed_client::cancel_attended(config, &intent.id).await {
                eprintln!("Managed request cleanup could not be confirmed: {error}");
            }
            if let Err(error) = outcome {
                eprintln!("Attended transport ended with error: {error:#}");
            }
            // The host deliberately returns to foreground polling rather than
            // becoming an unattended service or silently auto-approving.
        }
    }
    }).await
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let verb = args.first().map(String::as_str).unwrap_or("");
    match verb {
        "team-health" => {
            Client::team_health(&argument(&args, "-hub")?).await?;
            println!("Hub online");
            return Ok(());
        }
        "team-login" => {
            let pass = aegis_hub::team::password_input()?;
            let support = Client::team_login(
                Path::new(&argument(&args, "-destination")?),
                &argument(&args, "-hub")?,
                &argument(&args, "-tenant").unwrap_or_default(),
                &argument(&args, "-user")?,
                &argument(&args, "-edition")?,
                &argument(&args, "-alias")?,
                &pass,
            )
            .await?;
            println!("Linked. Support ID {support}");
            return Ok(());
        }
        "team-forget" => {
            anyhow::ensure!(argument(&args,"-confirm")?=="local-only","Confirm with -confirm local-only after stopping sharing. This cannot revoke the server credential.");
            Client::forget_team(Path::new(&argument(&args, "-config")?))?;
            println!("Local credential removed. Revoke the computer in the old Hub console.");
            return Ok(());
        }
        "team-logout" => {
            Client::team_logout(Path::new(&argument(&args, "-config")?)).await?;
            println!("Signed out");
            return Ok(());
        }
        "join" => {
            let invitation = argument(&args, "-invite")?;
            let code = argument(&args, "-code-file")?;
            let target = argument(&args, "-destination")?;
            let role = argument(&args, "-role")?;
            let password = zeroize::Zeroizing::new(String::from_utf8(
                aegis_hub::ledger::private_read(Path::new(&code), 128)?,
            )?);
            let card = aegis_hub::join::unlock(Path::new(&invitation), &password, &role)?;
            let origin = argument(&args, "-hub")?;
            ensure!(
                card.origin() == origin.trim_end_matches('/'),
                "Invitation does not match the expected Hub"
            );
            let result = card.install(Path::new(&target)).await?;
            println!(
                "Joined Hub as {}/{} ({})",
                result.tenant, result.alias, result.role
            );
            return Ok(());
        }
        #[cfg(feature = "experimental-managed-relay")]
        "managed-attended-connect" => {
            let config = argument(&args, "-config")?;
            let support = argument(&args, "-support")?;
            let listen = optional(&args, "-listen", "127.0.0.1:34930");
            ensure!(
                confirm("ATTENDED LAB ONLY. Type LAB to request an approved session: ")? == "LAB",
                "explicit foreground LAB confirmation required"
            );
            let viewer_path = args.iter().any(|v| v == "-viewer-exe");
            let viewer_hash = args.iter().any(|v| v == "-viewer-sha256");
            ensure!(
                viewer_path == viewer_hash,
                "-viewer-exe requires -viewer-sha256 and vice versa"
            );
            let viewer = if viewer_path {
                Some((
                    argument(&args, "-viewer-exe")?,
                    argument(&args, "-viewer-sha256")?,
                ))
            } else {
                None
            };
            return managed_controller_workflow(
                Path::new(&config),
                &support,
                args.iter().any(|v| v == "-pointer"),
                &listen,
                viewer.as_ref().map(|(p, sha)| (Path::new(p), sha.as_str())),
            )
            .await;
        }
        #[cfg(feature = "experimental-managed-relay")]
        "managed-attended-serve" => {
            let config = argument(&args, "-config")?;
            let forward = argument(&args, "-forward")?;
            ensure!(
                confirm("FOREGROUND LAB ONLY. Type LAB to serve individually approved requests: ")?
                    == "LAB",
                "explicit foreground LAB confirmation required"
            );
            return managed_host_workflow(Path::new(&config), &forward).await;
        }
        #[cfg(feature = "experimental-managed-relay")]
        "managed-attended-relay" => {
            let config = argument(&args, "-config")?;
            let id = argument(&args, "-session")?;
            let role = argument(&args, "-role")?;
            ensure!(
                confirm(
                    "EXPERIMENTAL ONLY. No password/unattended access. Type LAB to continue: "
                )? == "LAB",
                "explicit isolated-lab consent required"
            );
            if role == "controller" {
                let listen = optional(&args, "-listen", "127.0.0.1:34930");
                aegis_hub::managed_relay::controller(Path::new(&config), &id, &listen).await?;
            } else if role == "host" {
                let forward = argument(&args, "-forward")?;
                aegis_hub::managed_relay::host(Path::new(&config), &id, &forward).await?;
            } else {
                bail!("managed relay role must be host or controller");
            }
            return Ok(());
        }
        "managed-enroll" => {
            let hub = argument(&args, "-hub")?;
            let ca = argument(&args, "-ca")?;
            let identity = argument(&args, "-identity-dir")?;
            let token = argument(&args, "-token-file")?;
            let role = argument(&args, "-edition")?;
            let alias = argument(&args, "-alias")?;
            let support_id = aegis_hub::managed_client::enroll(
                &hub,
                Path::new(&ca),
                Path::new(&identity),
                Path::new(&token),
                &role,
                &alias,
            )
            .await?;
            println!("M43 native managed registration successful; Support ID: {support_id}");
            println!("Managed ID is not yet an authorization for the M26 desktop relay.");
            return Ok(());
        }
        "managed-heartbeat" => {
            let path = argument(&args, "-config")?;
            let expires = aegis_hub::managed_client::heartbeat(Path::new(&path)).await?;
            println!("Native device presence accepted; expires at Unix timestamp {expires}");
            return Ok(());
        }
        "managed-request" => {
            let path = argument(&args, "-config")?;
            let support = argument(&args, "-support")?;
            let response = aegis_hub::managed_client::request_attended(
                Path::new(&path),
                &support,
                args.iter().any(|v| v == "-pointer"),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            return Ok(());
        }
        "managed-password-request" => {
            let path = argument(&args, "-config")?;
            let support = argument(&args, "-support")?;
            let mode = argument(&args, "-mode")?;
            ensure!(
                matches!(mode.as_str(), "full" | "quick"),
                "password mode must be full or quick"
            );
            let response = aegis_hub::managed_client::request_password(
                Path::new(&path),
                &support,
                mode == "quick",
                args.iter().any(|v| v == "-pointer"),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            println!("No plaintext password is accepted on the command line. The target must verify locally.");
            return Ok(());
        }
        "managed-pending" => {
            let path = argument(&args, "-config")?;
            let response = aegis_hub::managed_client::pending_attended(Path::new(&path)).await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            return Ok(());
        }
        "managed-status" => {
            let path = argument(&args, "-config")?;
            let id = argument(&args, "-session")?;
            let response =
                aegis_hub::managed_client::attended_status(Path::new(&path), &id).await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            return Ok(());
        }
        "managed-approve" | "managed-deny" => {
            let path = argument(&args, "-config")?;
            let id = argument(&args, "-session")?;
            let approval = verb == "managed-approve";
            if approval {
                ensure!(confirm("Review the request in the Host console. Type APPROVE to consent to signaling only: ")? == "APPROVE",
                    "explicit foreground consent required");
            }
            let response =
                aegis_hub::managed_client::decide_attended(Path::new(&path), &id, approval).await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            return Ok(());
        }
        "managed-cancel" => {
            let path = argument(&args, "-config")?;
            let id = argument(&args, "-session")?;
            let response =
                aegis_hub::managed_client::cancel_attended(Path::new(&path), &id).await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
            return Ok(());
        }
        _ => {}
    }
    let cfg = argument(&args, "-config")?;
    let client = Client::from_config(Path::new(&cfg))?;
    match verb {
        "status" => {
            let p = client.identity().await?;
            println!("{}/{}/{} | Support ID {} | pin {}", p.tenant, p.role, p.alias, p.support_id, p.fingerprint);
        }
        "devices" => {
            for v in client.devices().await? {
                println!("{}  {:32}  online={}", v.support_id, v.alias, v.online);
            }
        }
        "heartbeat" => println!("Host Support ID: {}", client.heartbeat().await?),
        "pending" => {
            for s in client.pending().await? {
                println!("{} technician={} control={} expires={}", s.id, s.technician_key, s.requested_control, s.expires_at);
            }
        }
        "host" => host(&client, &argument(&args, "-forward")?).await?,
        "connect" => technician(&client, &argument(&args, "-support")?, args.iter().any(|a| a == "-control"), &optional(&args, "-listen", "127.0.0.1:34930")).await?,
        "revoke" => {
            let id = argument(&args, "-session")?;
            ensure!(valid_request_id(&id), "invalid session ID");
            println!("Revoked {}", client.revoke(&id).await?.id);
        }
        "deny" => {
            let id = argument(&args, "-session")?;
            ensure!(valid_request_id(&id), "invalid session ID");
            // There is no auto-approve CLI flag. Permission must originate
            // from foreground Host verification and an explicit human action.
            println!("Denied {}", client.decide(&id, false, false, "").await?.id);
        }
        _ => bail!("usage: aegis-link join -hub HTTPS_ORIGIN -invite ABS.aegis -code-file ABS -destination NEW_ABS -role host|technician | [FEATURE-GATED LAB: managed-attended-connect|managed-attended-serve|managed-attended-relay] managed-request|managed-pending|managed-status|managed-approve|managed-deny|managed-cancel -config ABS [-support 16DIGITS] [-session REQUEST_ID] [-pointer] | managed-enroll -hub HTTPS_ORIGIN -ca ABS -identity-dir ABS -token-file ABS -edition host|full -alias NAME | managed-heartbeat -config ABS | status|devices|heartbeat|pending|host|connect|revoke|deny -config ABS [-forward PRIVATE_IP:PORT] [-support PERMANENT_ID] [-control] [-listen 127.0.0.1:34930] [-session ID]"),
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("AEGIS Rust Link ERROR: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(all(test, feature = "experimental-managed-relay"))]
mod managed_m54_tests {
    use super::*;
    use serde_json::json;

    fn request() -> serde_json::Value {
        json!({
            "id": "0123456789abcdef0123456789abcdef",
            "request_id": "abcdef0123456789abcdef0123456789",
            "remote_control_authorized": false,
            "requester_id": "1111111111111111",
            "target_id": "2222222222222222",
            "scope": "view",
            "access_mode": "attended",
            "endpoint_password_checked": false,
            "expires_at": (chrono::Utc::now() + chrono::Duration::seconds(80)).to_rfc3339(),
            "phase": "pending"
        })
    }

    #[test]
    fn parsed_intent_requires_valid_exact_roles_and_scope() {
        let baseline = request();
        let first = managed_intent(&baseline).unwrap();
        assert_eq!(first.scope, "view");
        assert_eq!(first.requester, "1111111111111111");
        assert_eq!(first.target, "2222222222222222");
        let mut forged = baseline.clone();
        forged["access_mode"] = json!("quick_password");
        assert!(managed_intent(&forged).is_err());
        forged = baseline.clone();
        forged["endpoint_password_checked"] = json!(true);
        assert!(managed_intent(&forged).is_err());
        forged = baseline.clone();
        forged["remote_control_authorized"] = json!(true);
        assert!(managed_intent(&forged).is_err());
        forged = baseline.clone();
        forged["scope"] = json!("admin");
        assert!(managed_intent(&forged).is_err());
        forged = baseline.clone();
        forged["expires_at"] = json!("2000-01-01T00:00:00Z");
        assert!(managed_intent(&forged).is_err());
        forged = baseline.clone();
        forged["requester_id"] = json!("2222222222222222");
        assert!(managed_intent(&forged).is_err());
    }

    #[test]
    fn intent_identity_is_immutable_from_request_through_consent() {
        let baseline = request();
        let expected = managed_intent(&baseline).unwrap();
        let mut approved = baseline.clone();
        approved["phase"] = json!("consented_transport_only");
        assert!(same_managed_intent(
            &expected,
            &managed_intent(&approved).unwrap()
        ));
        approved["scope"] = json!("pointer");
        assert!(!same_managed_intent(
            &expected,
            &managed_intent(&approved).unwrap()
        ));
        approved = baseline.clone();
        approved["request_id"] = json!("11111111111111111111111111111111");
        assert!(!same_managed_intent(
            &expected,
            &managed_intent(&approved).unwrap()
        ));
        approved = baseline.clone();
        approved["target_id"] = json!("3333333333333333");
        assert!(!same_managed_intent(
            &expected,
            &managed_intent(&approved).unwrap()
        ));
    }

    #[test]
    fn lab_bridge_rejects_lan_and_unapproved_host_ports() {
        assert!(managed_loopback("127.0.0.1:34930", false).is_ok());
        assert!(managed_loopback("0.0.0.0:34930", false).is_err());
        assert!(managed_loopback("192.168.1.21:34930", false).is_err());
        assert!(managed_loopback("127.0.0.1:34920", true).is_ok());
        assert!(managed_loopback("127.0.0.1:22", true).is_err());
        assert!(managed_loopback("127.0.0.1:0", false).is_err());
    }
}
