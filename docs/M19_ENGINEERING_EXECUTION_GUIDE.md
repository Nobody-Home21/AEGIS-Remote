# AEGIS M19 — Full-source engineering delivery

**Release decision: NO-GO; engineering-only source.** The new Go mTLS signaling
service is a standalone, tested control-plane kernel. It **does not** yet enable
TeamViewer-like remote display, input, SaaS production, or unattended use.

## Required engineering environment

- Patched, supported Go **1.27.5 or newer supported release** with `go vet`,
  `go test -race`, and a C compiler (including on Windows for race testing).
  The service refuses to start if it was built with an older compiler.
- A working Rust MSVC + WASM toolchain as specified in `rust-toolchain.toml`;
  Rustfmt and Clippy installed; Windows SDK and target prerequisites.
- A **reviewed and pinned `Cargo.lock`**. The previous R5 archive did not
  include this file. The runner will not fabricate one or silently resolve
  dependencies for a commercial build.
- Two independently provisioned Windows test machines plus controlled relay,
  IdP, and cloud infrastructure for later integration and acceptance.

## Repository files

- `services/aegis-signaling/`: runnable Go TLS 1.3/mTLS server, in-memory
  tenant-scoped state, and executable negative/race/integration tests.
- `tools/run_m19_validation.py`: read-only, fail-closed engineering verifier.
- `docs/M19_ACCEPTANCE_DELTA.json`: all 18 commercial capability gates, none
  approved. Source evidence is never treated as deployment proof.
- `docs/M19_COMMERCIAL_ENGINEERING_PROGRESS.md`: implementation scope and
  outstanding P0 requirements.

## Run executable Go security tests

```powershell
cd services\aegis-signaling
go version
go vet ./...
go test -race -count=1 ./...
go test -count=10 ./...
```

**Windows cross-compile for engineering evidence only** (do not ship a binary
compiled with the older Go used in the original package-building container):

```powershell
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -o aegis-signaling-dev.exe ./cmd/aegis-signaling
```

On Windows native builds, reset any temporary `GOOS`, `GOARCH` and `CGO_ENABLED`
variables before race tests. The signaling executable deliberately refuses
non-loopback binds and requires independently provisioned certificate files.
No production certificates, private keys, or tenant identities are included.

## Run the full Rust/Go validation

Return to the repository root, with the reviewed `Cargo.lock` present:

```powershell
python -B tools\run_m19_validation.py --output quality\m19-execution\verification.json
```

This runs Go vet, race tests, engineering Windows cross-compilation, the
existing Python source contracts, Rustfmt, Cargo native check and strict Clippy,
all Rust tests and integration, encrypted loopback smoke, Rust WASM check and
strict Clippy, then Rust release build. Source hashes before/after must match.
**It does not mutate source or create a lockfile.** It fails if tools, tests,
lockfile or minimum compiler security versions are missing. Logs are in
`quality/m19-execution/logs/`.

The verifier **always reports production NO-GO** until separate G1–G7
production acceptance is implemented, independently executed, and reviewed.
An engineering test PASS cannot change the release verdict.

## Next release-critical integration milestone

1. Implement Rust host and technician mTLS signaling clients with certificate
   pinning, message authentication, timeouts and strict versioned API schema.
2. Connect host-local consent and Session-0-safe IPC to the grant-authority,
   bound to tenant, device, technician, peer handshake and requested mode.
3. Use a durable, replicated revoke/expiry state machine and require fresh
   authoritative entitlement before any screen/input transition.
4. Build a measured WAN media/data plane with TURN/TLS relay and an actual
   browser viewer; prove a two-Windows-machine session through hostile NAT.
5. Sign installer and updater, validate rollback, scale/HA/DR, abuse resistance,
   external penetration tests and objective latency/availability SLOs.

**Do not install the prototype as a customer-facing remote access service.**
