#!/usr/bin/env python3
"""M57 source-integrity and fail-closed production release verification.

Explicitly NOT a native Rust build gate and NOT a signature of provenance.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

EXPECTED = {
 'crates/aegis-hub/src/managed_relay.rs',
 'crates/aegis-hub/src/bin/aegis-link.rs',
 'crates/aegis-attended/src/lib.rs',
 'crates/aegis-attended/src/main.rs',
 'crates/aegis-ui/src/bin/viewer_lab.rs',
}
FALSE = (
 'hub_signaling_alone_authorizes_desktop',
 'signed_hub_media_capability_verified_in_inner_handshake',
 'host_approval_is_automatically_transferred_to_inner_engine',
 'native_rust_compilation_passed', 'native_rust_unit_tests_executed',
 'strict_clippy_passed', 'two_windows_machine_e2ee_session_passed',
 'live_request_binding_runtime_verified','host_input_revocation_runtime_verified',
 'full_host_quick_gui_product_integration_passed','unattended_authorization_implemented',
 'full_quick_password_channel_binding_complete','browser_e2ee_desktop_access_passed',
 'windows_installers_built_and_signed','independent_security_review_passed',
 'production_deployment_approved', 'active_managed_session_arbitrary_duration_limit',
)
TRUE = (
 'experimental_managed_relay_double_gated','attended_only',
 'per_request_domain_separated_inner_context_source',
 'exact_tenant_requester_target_request_scope_expiry_in_binding',
 'host_client_hello_rejects_wrong_binding',
 'full_gui_requires_tenant_target_and_binding','host_requires_explicit_managed_binding',
 'managed_gui_rejects_unscoped_or_cli_handoff',
 'sha256_pinned_local_gui_required',
 'independent_host_key_and_one_time_code_required',
 'independent_local_host_consent_required','view_only_disables_pointer_input',
 'legacy_mtls_and_crypto_source_unchanged','signed_presence_lease_renewal_retained',
 'one_use_relay_pairing_retained',
)

def digest(path: Path)->str:
 return sha256(path.read_bytes()).hexdigest()

def verify(root: Path)->list[str]:
 errors=[]
 def ck(cond:bool,msg:str):
  if not cond:errors.append(msg)
 gate=json.loads((root/'M57_RELEASE_GATES.json').read_text())
 ck(gate.get('status')=='NO-GO' and gate.get('safe_existing_hub')=='LEAVE_UNCHANGED',
    'production safety status invalid')
 ck(gate.get('official_hub_origin')=='https://aegis.securegatewaylabs.com' and
    gate.get('public_tls_port')==443, 'wrong approved Hub origin')
 ck(gate.get('default_cargo_features')==[], 'experimental feature enabled by default')
 ck(len(gate.get('unverified',[]))>=10,'critical unverified gates missing')
 for field in TRUE: ck(gate.get(field) is True,'expected defensive gate missing: '+field)
 for field in FALSE: ck(gate.get(field) is False,'unsupported claim allowed: '+field)
 old=json.loads((root/'M56_SOURCE_BASELINE.json').read_text())
 old_rust=old['rust_files']
 ck(len(old_rust)==82 and old['source_files_count']==651 and
    old['original_archive_sha256']=='a9fcb24e3aae821081a2db06e74da70ae9860277dbab0fe469109e39b471bda1',
    'unverified M56 input baseline')
 current={p.relative_to(root).as_posix():p for p in (root/'crates').rglob('*.rs')}
 ck(set(current)==set(old_rust),'missing or extra Rust product modules')
 changed={p for p in current if digest(current[p])!=old_rust.get(p)}
 ck(changed==EXPECTED, 'unexpected modified Rust modules: '+str(sorted(changed)))
 for p,expected in old['pinned_legacy'].items():
  ck((root/p).is_file() and digest(root/p)==expected,'legacy cryptographic trust boundary changed: '+p)
 checks={
 'default-off Cargo': 'default = []' in (root/'crates/aegis-hub/Cargo.toml').read_text(),
 'request bound to exact fields': all(x in (root/'crates/aegis-hub/src/managed_relay.rs').read_text() for x in
    ['AEGIS-M57-INNER-ATTENDED-MANAGED-V1','tenant, session, request, requester, target, scope',
     'canonical_expiry.as_str()', 'hash.update(u16::try_from(field.len())?.to_be_bytes())']),
 'Full sender derives from immutable managed intent': all(x in (root/'crates/aegis-hub/src/bin/aegis-link.rs').read_text() for x in
    ['fn request_inner_tag(', '&intent.requester, &intent.target, &intent.scope',
     'let inner_tag = request_inner_tag(&intent, &me.tenant_id)?;',
     '&me.tenant_id, &intent.target, &inner_tag','only the request-bound foreground GUI']),
 'Host requires distinct local binding': all(x in (root/'crates/aegis-attended/src/main.rs').read_text() for x in
    ['struct ManagedHostBinding','valid_managed_inner_tag(&binding.tag, scope)',
     'managed_scope.is_some() != managed_binding.is_some()',
     '(binding.tenant, binding.target, binding.tag, None)']),
 'inner ClientHello already Host-authenticated': all(x in (root/'crates/aegis-attended/src/lib.rs').read_text() for x in
    ['c.tenant != permit.tenant','c.endpoint != permit.device',
     'c.technician != *web.unwrap_or(&permit.technician)',
     'let (server, mut keys) = accept(&client, identity)']),
 'inner transcript derives from context': all(x in (root/'crates/aegis-crypto/src/lib.rs').read_text() for x in
    ['context: &server.context', 'canonical_transcript(&self.hello, server)',
     'server.context != self.hello.context']),
 'GUI rejects unbound launch': all(x in (root/'crates/aegis-ui/src/bin/viewer_lab.rs').read_text() for x in
    ['fn parse_managed_launch','args.len() != 11','--managed-tenant',
     '--managed-target','--managed-tag','managed_context.is_none()',
     'tenant, endpoint: target, technician: tag',
     'managed_pointer_permitted(managed_scope, client.mode())']),
 'one-time and Host signing preserved': 'pairing_proof' in (root/'crates/aegis-attended/src/lib.rs').read_text() and
    'server.signature' in (root/'crates/aegis-crypto/src/lib.rs').read_text(),
 'independent consent unchanged':'let expected = format!("APPROVE {}", intent.id);' in
    (root/'crates/aegis-hub/src/bin/aegis-link.rs').read_text(),
 'HUB managed source not silently enabled':'if relay_enabled { router.merge(relay::routes()) } else { router }' in
    (root/'crates/aegis-hub/src/server/managed.rs').read_text(),
 }
 for name,okay in checks.items():ck(okay, 'code security boundary absent: '+name)
 manifest=json.loads((root/'SOURCE_MANIFEST.json').read_text())
 files={}
 for p in root.rglob('*'):
  rel=p.relative_to(root)
  if {'__pycache__','.pytest_cache'}.intersection(rel.parts) or p.suffix=='.pyc':continue
  if p.is_symlink():errors.append('symlink present: '+rel.as_posix())
  if p.is_file() and rel.as_posix()!='SOURCE_MANIFEST.json':files[rel.as_posix()]=digest(p)
 ck(len(files)>=650 and manifest.get('application_runtime_rust_files')==82,
    'cumulative package incomplete')
 ck(files==manifest.get('files'),'SHA-256 mismatch / missing source or undeclared additions')
 for p in changed:
  ck('thepalaceus.com' not in current[p].read_text().lower(), 'forbidden project hostname')
 return errors

def main()->int:
 parser=argparse.ArgumentParser()
 parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
 parser.add_argument('--require-production',action='store_true')
 args=parser.parse_args()
 try: errors=verify(args.root.resolve())
 except (ValueError,OSError,KeyError,TypeError,RuntimeError) as exc: errors=[str(exc)]
 if errors:
  print('M57 SOURCE FAIL: '+'; '.join(errors),file=sys.stderr)
  return 3
 print('M57 SOURCE PASS: manifest, exact Rust changes, request binding, negative release policy')
 if args.require_production:
  print('M57 PRODUCTION NO-GO: native proof, device acceptance and signed media authorization unavailable')
  return 3
 return 0

if __name__=='__main__':raise SystemExit(main())
