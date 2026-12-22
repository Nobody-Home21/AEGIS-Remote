#!/usr/bin/env python3
"""Verify cumulative M56 hashes, source boundaries and negative production gate.

This is a SOURCE-level check. It does not compile Rust, prove encryption, or
provide permission to deploy the experimental HUB to production.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

EXPECTED_RUST_CHANGES={
 'crates/aegis-hub/src/managed_relay.rs',
 'crates/aegis-hub/src/bin/aegis-link.rs',
 'crates/aegis-attended/src/main.rs',
 'crates/aegis-ui/src/bin/viewer_lab.rs',
}
TRUE_FIELDS={
 'experimental_managed_relay_double_gated','managed_attended_only',
 'live_lab_gui_launch_source_implemented','sha256_pinned_local_gui_required',
 'gui_fixed_loopback_and_managed_scope','gui_does_not_auto_approve_or_auto_connect',
 'view_scope_disables_local_gui_pointer_input','local_host_managed_scope_ceiling',
 'independent_local_host_consent_required','controller_ws_ping_while_pairing',
 'legacy_mtls_bridge_unchanged','single_presence_supervisor_per_workflow',
}
FALSE_FIELDS={
 'active_managed_session_arbitrary_duration_limit','hub_signaling_authorizes_desktop',
 'local_host_scope_cryptographically_bound_to_managed_grant',
 'native_rust_compilation_passed','native_rust_unit_tests_executed',
 'strict_clippy_passed','two_windows_machine_e2ee_session_passed',
 'continuous_gui_stream_over_hub_runtime_verified',
 'host_control_revocation_runtime_verified',
 'full_host_quick_gui_product_integration_passed','unattended_authorization_implemented',
 'full_quick_password_channel_binding_complete','browser_e2ee_desktop_access_passed',
 'windows_installers_built_and_signed','independent_security_review_passed',
 'production_deployment_approved',
}

def digest(p:Path)->str:
 return sha256(p.read_bytes()).hexdigest()

def verify(root:Path)->list[str]:
 errors=[]
 def check(condition:bool, message:str):
  if not condition: errors.append(message)
 gate=json.loads((root/'M56_RELEASE_GATES.json').read_text())
 check(gate.get('status')=='NO-GO' and gate.get('safe_existing_hub')=='LEAVE_UNCHANGED',
       'production safety status invalid')
 check(gate.get('official_hub_origin')=='https://aegis.securegatewaylabs.com' and gate.get('public_tls_port')==443,
       'wrong external HUB endpoint/port')
 check(gate.get('managed_pairing_window_seconds')==105 and gate.get('legacy_deferred_join_seconds')==35,
       'managed/legacy pairing timeout contract changed')
 check(gate.get('default_cargo_features')==[],'experiment not explicitly opt-in')
 check(len(gate.get('unverified',[]))>=10,'unverified hard acceptance gates missing')
 for key in TRUE_FIELDS: check(gate.get(key) is True, 'missing safe policy: '+key)
 for key in FALSE_FIELDS: check(gate.get(key) is False, 'unsupported claim: '+key)
 baseline=json.loads((root/'M55_SOURCE_BASELINE.json').read_text())
 old_rust=baseline.get('rust_files',{})
 check(len(old_rust)==82 and baseline.get('source_files_count')==638 and
       baseline.get('archive_sha256')=='f2f7316f09ddb2226549a9b25b1c487eb36a056f09476e632ddbd096d4e6e5ad',
       'M55 provenance baseline invalid')
 actual_rust={p.relative_to(root).as_posix() for p in root.rglob('*.rs')}
 check(actual_rust==set(old_rust),'82-file cumulative Rust inventory changed')
 changed={name for name,old in old_rust.items()
          if not (root/name).is_file() or digest(root/name)!=old}
 check(changed==EXPECTED_RUST_CHANGES, 'unexpected M55-to-M56 Rust changes: '+', '.join(sorted(changed)))
 for name,old in baseline.get('pinned_legacy',{}).items():
  check((root/name).is_file() and digest(root/name)==old,
        'legacy cryptographic trust boundary modified: '+name)
 hub_cargo=(root/'crates/aegis-hub/Cargo.toml').read_text()
 hub=(root/'crates/aegis-hub/src/server/managed.rs').read_text()
 link=(root/'crates/aegis-hub/src/bin/aegis-link.rs').read_text()
 relay=(root/'crates/aegis-hub/src/managed_relay.rs').read_text()
 gui=(root/'crates/aegis-ui/src/bin/viewer_lab.rs').read_text()
 host=(root/'crates/aegis-attended/src/main.rs').read_text()
 check(bool(re.search(r'(?m)^default\s*=\s*\[\s*\]$',hub_cargo)) and
       'if relay_enabled { router.merge(relay::routes()) } else { router }' in hub,
       'missing double feature/config gate')
 for desc,condition in {
   'controller responds to WS PING': 'async fn await_local_viewer' in relay and
       'outbound.send(Message::Pong(data)).await?' in relay,
   'managed-only deferred Host listener': 'async fn managed_deferred_host' in relay and
       'MANAGED_PAIRING_WINDOW' in relay,
   'GUI hash and local path': 'validate_attended_viewer(viewer_path, viewer_sha256)?' in relay and
       '"aegis-viewer-lab.exe"' in relay,
   'GUI launched directly without shell': 'tokio::process::Command::new(viewer_path)' in relay and
       'process.arg("--managed-bridge")' in relay and '.arg("--managed-scope").arg(scope)' in relay,
   'GUI never automatically opens E2EE': 'fn parse_managed_launch' in gui and
       'ui.add_enabled(self.control.is_none() && !self.managed_bridge' in gui,
   'GUI worker refuses view-only pointer': 'managed_pointer_permitted(managed_scope, client.mode())' in gui and
       'scope != Some(ManagedLabScope::View)' in gui,
   'GUI outcomes fail closed': 'result.load(Ordering::Acquire) != 1' in gui and
       'managed_had_frame' in gui,
   'Host local approval scope cap': 'managed_scope == Some(Consent::ViewOnly)' in host and
       '"--host-windows-managed-port"' in host,
   'one signed presence worker': 'host_under_presence' in link and
       'controller_under_presence' in link and 'controller_verified_viewer_under_presence' in link,
   'request immutability': 'same_managed_intent(&observed, &intent)' in link,
   'no implicit Host consent': 'let expected = format!("APPROVE {}", intent.id);' in link,
   'new Rust isolated keepalive test': 'controller_answers_ws_keepalive_while_user_prepares_gui' in relay,
 }.items():check(condition,'source integration invariant missing: '+desc)
 check(not any(unsafe in (link+relay+gui+host).lower() for unsafe in
         ('thepalaceus.com','thepalaceus.org','http://aegis.securegatewaylabs.com')),
       'disallowed endpoint detected in M56 source')
 manifest=json.loads((root/'SOURCE_MANIFEST.json').read_text())
 declared=manifest.get('files',{})
 source={}
 for p in root.rglob('*'):
  rel=p.relative_to(root)
  if {'__pycache__','.pytest_cache'}.intersection(rel.parts) or p.suffix=='.pyc':continue
  if p.is_symlink(): errors.append('source symlink: '+rel.as_posix())
  if p.is_file() and rel.as_posix()!='SOURCE_MANIFEST.json':source[rel.as_posix()]=p
 check(len(source)>=638 and manifest.get('application_runtime_rust_files')==82,
       'source package smaller than M55')
 check(set(source)==set(declared),'manifest source path mismatch')
 for name,path in source.items():
  if digest(path)!=declared.get(name):errors.append('SHA-256 mismatch: '+name)
 return errors

def main()->int:
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1])
 parser.add_argument('--require-production',action='store_true')
 args=parser.parse_args()
 try:errors=verify(args.root.resolve())
 except (OSError,ValueError,KeyError,TypeError) as exc:errors=[str(exc)]
 if errors:
  for err in errors:print('M56 SOURCE EVIDENCE INVALID: '+err,file=sys.stderr)
  return 3
 print('AEGIS M56 verified cumulative source integrity; production NO-GO')
 return 3 if args.require_production else 0

if __name__=='__main__':raise SystemExit(main())
