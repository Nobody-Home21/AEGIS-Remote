# M18 v3.6.0 Build HF2: service unit-test scope import

This is a minimal compilation fix on top of Crypto HF1. It **does not** change the service health listener or the service host policy; it makes private parent-module items visible to the test submodule.

## Original E0425 issue

The nested `mod tests` in `crates/aegis-service/src/main.rs` referenced `is_health_request` and `MAX_INFLIGHT_HEALTH` without importing them from the parent module. The compiler reported 12 E0425 errors because test modules are separate Rust module namespaces.

## Correction

```rust
#[cfg(test)]
mod tests {
    use super::{is_health_request, MAX_INFLIGHT_HEALTH};
    // existing tests unchanged
}
```

The corrected `main.rs` is also shipped separately for patching an existing source tree. Do not overwrite `Cargo.lock`, the local test report, or custom configuration when applying only the patch.

## Windows verification, from the source root

```powershell
cargo check --locked -p aegis-service --all-targets
cargo test --locked -p aegis-service -- --nocapture
cargo check --locked --workspace --exclude aegis-web --all-targets
cargo test --locked --workspace --exclude aegis-web
cargo fmt --all -- --check
cargo clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
```

If your local project lacks `Cargo.lock`, generate and review the lockfile before using `--locked`. A failing subsequent crate indicates a separate issue; do not conceal compiler diagnostics or mark release gates passed.

**Release remains NO-GO until G0–G7 executable acceptance criteria are met.**
