# AEGIS M57 — request-bound attended session: isolated lab procedure

**Classification: uncompiled experimental Rust engineering source. Do not deploy over an installed or production HUB.** M57 retains the approved public origin `https://aegis.securegatewaylabs.com` on TCP 443; use a **separate**, disposable lab HUB/tenant and lab credentials instead of connecting experimental binaries to production. Both the compile-time feature and the run-time server-config gate must be explicitly enabled in that lab.

## Why M57 is different from M56

The managed mode no longer accepts a generic inner attended listener with `lab/attended-host/technician` as the E2EE identity. The HUB TLS-authenticated Full and Host control-plane workflows independently derive a **nonsecret request tag** from the tenant, Full requester, Host target, managed ID and request ID, requested scope, and immutable expiry. The canonical transcript is domain-separated (`AEGIS-M57-INNER-ATTENDED-MANAGED-V1`) and length-prefixed before SHA-256. A tag has the form `m57:<view|pointer>:<16-digit-requester-id>:<64-lowercase-hex-digest>`.

In the GUI ClientHello, the existing `Context.tenant` is the real tenant ID, `Context.endpoint` is the Host Support ID, and `Context.technician` is the exact M57 tag. The Host's independent local permit must expect **those same strings**. The existing inner ECDHE/ML-KEM session transcript is signed by the Host and KDF-bound to that Context. Scope, request-ID, tenant, or expiry substitution changes the digest and denies the handshake before desktop capture or input. The one-time secret is independently proved inside the established encrypted channel.

**Security boundary:** The tag is not a credential and is not itself signed by the HUB. An administrator must still validate that the tag was produced from the **correct authenticated HUB response**, and the Host operator still has to initiate the separate attended process and type a separate local approval. Production needs automatic signed-grant transfer and proof of live revocation at the desktop-input engine.

## Build / nonproduction preparation

1. Extract the package on a build agent with working Cargo/rustc/rustfmt. Execute `tools/run-m57-native-gates.sh` on Linux and `tools/Run-M57-Native-Gates.ps1` on Windows. Run with `--locked`, source integrity checks and strict Clippy; a native toolchain is required. **These tests were not run in the packaging environment.**
2. Provision **two different** Windows lab machines, Host and Full, and an isolated test HUB using a separate CA and managed ledger. Enroll both devices in the same lab tenant. Authorize an exact expiring Full-to-Host attended grant. Avoid unattended/password modes.
3. Build `aegis-link`, `aegis-attended-lab` and `aegis-viewer-lab`. Verify GUI SHA-256 manually from the binary you are about to execute. The production HUB must remain stopped/untouched by this experiment.

## Host (device A)

Start the managed Host poller first, on the attended listener port chosen for that session:

```powershell
./aegis-link.exe managed-attended-serve -config C:\AegisLab\Host\managed.json -forward 127.0.0.1:34920
```

After the Full request arrives, verify the tenant, enrolled requester, exact target ID, scope and expiry. The poller prints a one-line **foreground Host command containing the M57 request tag**. Copy that exact command into a separate Host console for this request. Example placeholders only:

```powershell
./aegis-attended-lab.exe --host-windows-managed-port 34920 view TENANT TARGET_SUPPORT_ID M57_REQUEST_TAG
```

The Host must explicitly type `APPROVE VIEW` or `APPROVE CONTROL` into its attended console, separately from typing `APPROVE <32-hex-request-ID>` into the managed poller. Copy the fresh Host P-384 SEC1 public identity and 64-hex pairing secret to the verified Full operator over a trusted out-of-band channel. Do not reuse a tag, Host key, code or approval from another request. This remains a foreground LAB workflow, not an unattended service.

## Full (device B)

```powershell
$viewer = 'C:\AegisLab\Bin\aegis-viewer-lab.exe'
$sha = (Get-FileHash -LiteralPath $viewer -Algorithm SHA256).Hash.ToLowerInvariant()
./aegis-link.exe managed-attended-connect -config C:\AegisLab\Full\managed.json -support TARGET_SUPPORT_ID -listen 127.0.0.1:34930 -viewer-exe $viewer -viewer-sha256 $sha
```

For pointer permission, use `-pointer` **only** with the corresponding exact managed grant and local Host approval. The GUI receives immutable local arguments `--managed-bridge`, `--managed-scope`, `--managed-tenant`, `--managed-target` and `--managed-tag`. It cannot supply a remote address, reuse an M56 unbound launch, fall back to the one-frame CLI, or substitute a separate coordinator grant. Enter the independently verified Host key and one-time secret, then manually click Connect. Revocation, stale-frame click, lock/UAC, missing pairing secret or mismatch must fail closed.

## Required acceptance tests (not certified)

Record actual compiled-native results for exact-match view and pointer, wrong request ID, changed tenant, wrong target, changed expiry, wrong scope, replay, wrong Host key, wrong pairing secret, interrupted upgrade, network cut, idle keepalive, active revocation, Host local STOP, Windows lock/UAC and process teardown. The test must run between two physical Windows machines using an isolated HUB on external TCP 443. Independent signatures, identity protection and end-to-end input revocation require separate verification. No five-minute or fixed active-session cap is imposed; **initial pairing and grant expiration remain bounded**.

The production release gate remains **NO-GO** until the native build, cryptographic intent provenance, actual desktop session, unattended and browser security validations, signed NSIS installers, rollback/HA and independent security review are complete.
