//! Rust-only offline provisioning authority and enrolled-only Hub server.
use aegis_hub::{ledger, pki, server};
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

fn argument(args: &[String], flag: &str) -> Result<String> {
    let position = args
        .iter()
        .position(|s| s == flag)
        .with_context(|| format!("missing {flag}"))?;
    args.get(position + 1)
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}

fn path_argument(args: &[String], flag: &str) -> Result<PathBuf> {
    let path = PathBuf::from(argument(args, flag)?);
    anyhow::ensure!(path.is_absolute(), "{flag} must be absolute");
    Ok(path)
}

async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let verb = args.first().map(String::as_str).unwrap_or("");
    match verb {
        "bootstrap" => {
            let root = path_argument(&args, "-dir")?;
            let server = argument(&args, "-server-name")?;
            let tenant = argument(&args, "-tenant")?;
            pki::bootstrap(&root, &server, &tenant)?;
            println!("Rust AEGIS Hub bootstrapped at {}. Move CA key offline before serving.", root.display());
        }
        "invite" => {
            let root=path_argument(&args,"-dir")?;
            let output=path_argument(&args,"-output")?;
            let code=path_argument(&args,"-code-file")?;
            let tenant=argument(&args,"-tenant")?;
            let role=argument(&args,"-role")?;
            let alias=argument(&args,"-alias")?;
            let item=aegis_hub::join::issue(&root,&tenant,&role,&alias,&output,&code)?;
            println!("Invitation issued for {tenant}/{alias} ({role}). Valid for 24 hours. Device key ID {}",item.fingerprint);
            println!("Send the .aegis file privately. Deliver the code separately to the verified recipient.");
        }
        "enroll" => {
            let root = path_argument(&args, "-dir")?;
            let tenant = argument(&args, "-tenant")?;
            let role = argument(&args, "-role")?;
            let alias = argument(&args, "-alias")?;
            let result = pki::enroll(&root, &tenant, &role, &alias)?;
            println!("Enrolled {tenant}/{role}/{alias} | fingerprint {} | Support ID {}", result.fingerprint, result.support_id);
            println!("Distribute private credential bundle through approved provisioning channels only.");
        }
        "rotate-host" => {
            let root = path_argument(&args, "-dir")?;
            let tenant = argument(&args, "-tenant")?;
            let alias = argument(&args, "-alias")?;
            let result = pki::rotate_host(&root, &tenant, &alias)?;
            println!("Host certificate rotated. Persistent Support ID: {}. Old key disabled.", result.support_id);
        }
        "disable" => {
            let root = path_argument(&args, "-dir")?;
            let fingerprint = argument(&args, "-pin")?;
            let result = pki::disable(&root, &fingerprint)?;
            println!("Disabled {}/{}/{}; related sessions revoked", result.tenant, result.role, result.alias);
        }
        "managed-init" => {
            let state = path_argument(&args, "-state")?;
            server::managed::initialize(&state)?;
            println!("Separate M43 managed ledger initialized at {}", state.display());
            println!("Legacy Hub enrollment state was not changed.");
        }
        "managed-issue" => {
            let state = path_argument(&args, "-state")?;
            let tenant = argument(&args, "-tenant")?;
            let edition = argument(&args, "-edition")?;
            let uses: u32 = argument(&args, "-uses")?.parse()?;
            let hours: i64 = argument(&args, "-hours")?.parse()?;
            let output = path_argument(&args, "-output")?;
            anyhow::ensure!(!output.exists(), "enrollment-token output already exists");
            let token = server::managed::issue_key(&state, &tenant, &edition, uses, hours)?;
            aegis_hub::ledger::write_private_new(&output, token.as_bytes())?;
            println!("One-time enrollment key saved to {} (mode 0600)", output.display());
            println!("Transfer only through approved secret delivery; do not put token on a process command line.");
        }
        "managed-inventory" => {
            let state = path_argument(&args, "-state")?;
            let data = server::managed::inventory(&state)?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }
        "managed-disable-device" => {
            let state = path_argument(&args,"-state")?;
            let id = argument(&args,"-id")?;
            server::managed::disable_device(&state,&id)?;
            println!("Managed device disabled. Support ID preserved as a tombstone.");
        }
        "managed-authorize-device" => {
            let state=path_argument(&args,"-state")?;
            let requester=argument(&args,"-requester")?;
            let target=argument(&args,"-target")?;
            let mode=argument(&args,"-mode")?;
            let scope=argument(&args,"-scope")?;
            let hours:i64=argument(&args,"-hours")?.parse()?;
            server::managed::authorize_device(&state,&requester,&target,&mode,&scope,hours)?;
            println!("Device access policy added. Managed signaling only; no relay grant issued.");
        }
        "managed-revoke-access" => {
            let state=path_argument(&args,"-state")?;
            let requester=argument(&args,"-requester")?;
            let target=argument(&args,"-target")?;
            let mode=argument(&args,"-mode")?;
            server::managed::revoke_device_access(&state,&requester,&target,&mode)?;
            println!("Access grant removed; pending/approved requests cancelled.");
        }
        "managed-revoke-key" => {
            let state = path_argument(&args,"-state")?;
            let digest = argument(&args,"-sha256")?;
            server::managed::revoke_key(&state,&digest)?;
            println!("Enrollment key revoked. Existing devices remain enrolled.");
        }
        "inspect-state" => {
            let file = path_argument(&args, "-state")?;
            let (state, active) = ledger::inspect_snapshot(&file)?;
            println!("AEGIS ledger valid: {} enrollments; {} sessions; {} replay markers; {} audit records", state.registry.len(), state.sessions.len(), state.requests.len(), state.audit.len());
            println!("Verified referenced history and replay index. Active IP blocks {active}. Account records {}. No state written.", state.team.users.len());
        }
        #[cfg(feature = "attended-assist")]
        "serve-assist" => {
            let config = pki::load_server(&path_argument(&args, "-config")?)?;
            server::serve_assist(config).await?;
        }
        "geo-check"=>{
            let v6=if args.iter().any(|a|a=="-ipv6"){Some(path_argument(&args,"-ipv6")?)}else{None};
            aegis_hub::geo::check_csv(&path_argument(&args,"-ipv4")?,v6.as_deref())?;
        }
        "geo-install"=>{
            let cfg=pki::load_server(&path_argument(&args,"-config")?)?;
            let v6=if args.iter().any(|a|a=="-ipv6"){Some(path_argument(&args,"-ipv6")?)}else{None};
            aegis_hub::geo::install(&cfg.state_file,&argument(&args,"-tenant")?,&argument(&args,"-user")?,&path_argument(&args,"-ipv4")?,v6.as_deref())?;
        }
        "geo-monitor"=>{
            let cfg=pki::load_server(&path_argument(&args,"-config")?)?;
            aegis_hub::geo::monitor(&cfg.state_file)?;
            println!("Country policy switched to monitoring. Other firewall controls remain active.");
        }
        "team-check-federation"=>{
            let cfg=pki::load_server(&path_argument(&args,"-config")?)?;
            server::identity::check_file(&cfg.state_file,&path_argument(&args,"-policy")?)?;
            println!("Federation recovery checks passed. No changes made.");
        }
        "team-federate"=>{
            let cfg=pki::load_server(&path_argument(&args,"-config")?)?;
            server::identity::configure(&cfg.state_file,&path_argument(&args,"-policy")?)?;
            println!("Federated login and device grants committed. Start the Hub and verify sign-in.");
        }
        "serve-team"=>{let cfg=pki::load_server(&path_argument(&args,"-config")?)?;server::serve_team(cfg,&path_argument(&args,"-assets")?).await?;}
        "team-reset-admin"=>{let cfg=pki::load_server(&path_argument(&args,"-config")?)?;aegis_hub::team::reset_admin(&cfg,&argument(&args,"-tenant")?,&argument(&args,"-user")?,&aegis_hub::team::password_input()?)?;println!("Administrator password reset. Linked devices require sign-in.");}
        "team-create"=>{let cfg=pki::load_server(&path_argument(&args,"-config")?)?;aegis_hub::team::create_tenant(&cfg,&argument(&args,"-tenant")?,&argument(&args,"-user")?,&aegis_hub::team::password_input()?)?; println!("Tenant created");}
        "serve-web"=>{let cfg=pki::load_server(&path_argument(&args,"-config")?)?;server::serve_web(cfg,&path_argument(&args,"-assets")?).await?;}
        "serve" => {
            let config = pki::load_server(&path_argument(&args, "-config")?)?;
            server::serve(config).await?;
        }
        _ => bail!("usage: aegis-hub invite -dir ABS -tenant NAME -role host|technician -alias NAME -output ABS.aegis -code-file ABS | bootstrap -dir ABS -server-name HOST -tenant TENANT | enroll -dir ABS -tenant TENANT -role host|technician -alias NAME | rotate-host -dir ABS -tenant TENANT -alias NAME | disable -dir ABS -pin EXACT_CERT_SPKI_SHA256 | inspect-state -state ABS | serve-web -config ABS -assets ABS | serve -config ABS | managed-init -state ABS | managed-issue -state ABS -tenant NAME -edition host|full -uses N -hours N -output ABS | managed-inventory -state ABS | managed-disable-device -state ABS -id ID | managed-revoke-key -state ABS -sha256 DIGEST | managed-authorize-device -state ABS -requester 16ID -target 16ID -mode attended|full_password|quick_password -scope view|pointer -hours 1..720 | managed-revoke-access -state ABS -requester 16ID -target 16ID -mode MODE"),
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("AEGIS Rust Hub ERROR: {e:#}");
        std::process::exit(1);
    }
}
