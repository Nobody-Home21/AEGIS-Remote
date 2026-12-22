# M39 source boundary

This archive **preserves the complete HF7 source** and adds the product-redesign
contract plus a runnable Python reference **domain model**, not a deployable
replacement. The live Rust Hub remains at its original M38 API protocol. The
new reference code is intentionally NOT wired into `serve-web`, systemd,
Windows editions, the Web Portal or real remote control sessions.

## Verify the new foundation

Run from the archive source root:

```bash
python3 -m pip install -r managed_control/requirements.txt
PYTHONPATH=. python3 -m unittest discover -s managed_control/tests -v
python3 -B -m quality.full_product_sanity --root .
```

The tests cover scoped owner/admin/operator roles, group assignment, audit,
one-time expiring enrollment tokens, P-384 signed device-challenge proof,
collision-checked ID issuance, replay rejection, tenant boundaries, Quick
password rotation/lockout and a client-local Full Argon2id password verifier.

**Security caveat:** this offline model does not implement an IdP login, online
certificate authority, public network enrollment endpoint, PAKE, actual
remote session authorization or Windows private key storage. Directly exposing
it over HTTP would be unsafe. The production service belongs in the Rust Hub
behind independently tested TLS, authentication and rate limits.

Read `PRODUCT_CONTRACT.md` first for the target and phased acceptance gates.

The example proposed Host config is `deploy/m39/host-enrollment.example.json`.
Validate filled-in values via `python3 -m managed_control.validate_config
/absolute/private/host-enroll.json`. The validator never enrolls a client.
Run a safe offline demonstration with `python3 -m managed_control.demo`.
