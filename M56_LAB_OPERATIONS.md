# AEGIS M56 - isolated attended graphical-viewer lab guide

**Do not deploy to the existing Hub.** The following are commands for a fresh, disposable, explicitly authorized lab once a real Cargo/Rust toolchain is installed and the native build gates pass. Successful Python source tests are insufficient.

## Required preparation

- Two distinct Windows test machines (one Full technician, one foreground Host), an isolated nonproduction Linux/Windows Hub with unique enrollment/tenant identities and a certificate whose SAN matches the lab endpoint. The production Hub URL is `https://aegis.securegatewaylabs.com` on TCP 443; **do not point experimental clients at the installed production service**.
- Explicitly enable the nondefault `experimental-managed-relay` Cargo feature **and** the server config `experimental_managed_relay_enabled=true`, using a separate ledger and backup. Neither gate should be altered for production.
- Independently enroll devices, create a finite exact requester-target attended grant, confirm current signed presence and verify `view` first. Keep all viewer and Host endpoints loopback-only.
- Build and validate the local viewer executable in a clean build tree, and record its exact SHA-256 digest; manually pin that digest. This is not a substitute for signing/auditing the executable.

## Build validation (mandatory, not yet executed here)

Linux:

```bash
bash tools/run-m56-native-gates.sh
```

Windows PowerShell 7:

```powershell
./tools/Run-M56-Native-Gates.ps1
```

The native scripts execute `cargo fmt`, `cargo test`, strict `cargo clippy` and release builds, then verify the **negative production gate**. Toolchain absence fails with exit code 20. A passing native source build still does not establish Windows endpoint integration.

## Foreground Host (test machine A)

Start the **separate foreground, locally consented attended listener** with local view-only ceiling:

```powershell
./aegis-attended-lab.exe --host-windows-managed-port 34920 view
```

The user sees a fresh P-384 Host public-key pin and one-time pairing secret and explicitly approves `APPROVE VIEW` on the Host. Both must be communicated over a separately trusted channel. For controlled pointer testing, use `pointer` in a new session and require explicit `APPROVE CONTROL` locally; never upgrade an existing view-only session.

Then run the **separate managed Host poller** in a foreground console using the Host's enrolled managed client configuration:

```powershell
./aegis-link.exe managed-attended-serve -config C:\AegisLab\Host\managed.json -forward 127.0.0.1:34920
```

Type `LAB` at the local console. Review each pending request and type the **exact** `APPROVE <32-hex-request-id>` only for the intended technician and requested scope. Refuse unmatched or expired requests. This is not unattended operation.

## Full technician (test machine B)

Build `aegis-viewer-lab.exe`, compute and manually verify the digest, then start the **interactive workflow**:

```powershell
$viewer = 'C:\AegisLab\Bin\aegis-viewer-lab.exe'
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $viewer).Hash.ToLowerInvariant()
./aegis-link.exe managed-attended-connect -config C:\AegisLab\Full\managed.json -support 1111111111111111 -listen 127.0.0.1:34930 -viewer-exe $viewer -viewer-sha256 $sha
```

Replace the **illustrative** 16-digit Support ID with the actual Host ID from lab inventory. To request pointer rather than view, append `-pointer`, only after an explicit signed pointer grant and Host approval.

The GUI opens with a fixed localhost bridge. Paste the Host's separately verified P-384 identity and fresh 64-hex pairing secret, then click **Connect once**. No connection or control is automatically approved. The GUI must show live authenticated frames; disconnect, denial and scope escalation must immediately stop data and input. Stop the Host poller with Ctrl+C after the test.

## Isolated external TCP 443 example

`deploy/rust-hub/compose-m56-isolated-lab-443.yaml` is a **nonproduction** example, exposing an internal container TLS listener on external port 443. It assumes a disposable machine and valid lab certificate, config and ledger; the original compose file still uses its inherited 8443 mapping. It does **not** compile experimental managed endpoints automatically. It is not safe to swap onto the installed HUB or point clients at it before the binary/config are validated.

## Lab acceptance record

Capture compiler/test logs and the exact binary SHA-256, tenant and device IDs with secrets redacted, success or denial for view/control, Host key mismatch, wrong code, attempt to change GUI localhost endpoint, expired approval, lost TCP, replay, revoked grant, Host STOP and Windows lock/UAC. For each case distinguish **source policy expectation** from **actual Rust network behavior**. Do not treat a one-frame CLI capture as GUI acceptance or a signaling approval as E2EE authentication.
