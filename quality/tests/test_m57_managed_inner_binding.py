"""M57 source, integrity and independently modeled session-tag regression.

No assertion here claims a Rust binary was built or an actual E2EE session run.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from quality.rust_contract import read_contract_text
import subprocess
import sys
import pytest

ROOT=Path(__file__).resolve().parents[2]
RUST=['crates/aegis-hub/src/managed_relay.rs',
      'crates/aegis-hub/src/bin/aegis-link.rs',
      'crates/aegis-attended/src/lib.rs',
      'crates/aegis-attended/src/main.rs',
      'crates/aegis-ui/src/bin/viewer_lab.rs']

def source(name:str)->str: return read_contract_text((ROOT/name))

@dataclass(frozen=True)
class Request:
    tenant: str='isolated-tenant'
    session: str='a'*32
    request: str='b'*32
    requester: str='1234567890123456'
    target: str='2345678901234567'
    scope: str='view'
    expiry: str='2030-10-10T10:30:00+00:00'

def independent_tag(r:Request)->str:
    fields=(r.tenant,r.session,r.request,r.requester,r.target,r.scope,r.expiry)
    h=sha256(b'AEGIS-M57-INNER-ATTENDED-MANAGED-V1\0')
    for value in fields:
        data=value.encode()
        h.update(len(data).to_bytes(2,'big'))
        h.update(data)
    return f'm57:{r.scope}:{r.requester}:{h.hexdigest()}'

@pytest.mark.parametrize('mutation',[
    {'tenant':'another-tenant'}, {'session':'c'*32}, {'request':'d'*32},
    {'requester':'3456789012345678'}, {'target':'4567890123456789'},
    {'scope':'pointer'}, {'expiry':'2030-10-10T10:31:00+00:00'},
])
def test_different_request_metadata_never_reuses_inner_context(mutation):
    base=Request()
    assert independent_tag(base)!=independent_tag(replace(base,**mutation))

def test_same_request_derives_exact_same_scoped_tag():
    tag=independent_tag(Request())
    assert tag==independent_tag(Request())
    assert tag.startswith('m57:view:1234567890123456:')
    assert len(tag.split(':')[-1])==64

def test_rust_domain_separation_and_length_prefix_match_model():
    relay=source(RUST[0]);link=source(RUST[1])
    assert 'AEGIS-M57-INNER-ATTENDED-MANAGED-V1\\0' in relay
    assert 'hash.update(u16::try_from(field.len())?.to_be_bytes())' in relay
    assert 'hash.update(field.as_bytes())' in relay
    for field in ('tenant', 'session', 'request', 'requester', 'target', 'scope', 'canonical_expiry.as_str()'):
        assert field in relay
    assert '&intent.expires_at.to_rfc3339()' in link
    assert 'let inner_tag = request_inner_tag(&intent, &me.tenant_id)?;' in link

def test_inner_cryptography_rejects_mismatched_attended_context_before_capture():
    rust=source('crates/aegis-attended/src/lib.rs')
    crypto=source('crates/aegis-crypto/src/lib.rs')
    assert rust.index('c.technician != *web.unwrap_or(&permit.technician)') < rust.index('let (server, mut keys) = accept(&client, identity)')
    assert 'server.context != self.hello.context' in crypto
    assert 'canonical_transcript(&self.hello, server)' in crypto
    assert 'pub fn valid_managed_inner_tag' in rust

def test_host_does_not_accept_legacy_unbound_managed_launch():
    host=source(RUST[3])
    assert 'managed_scope.is_some() != managed_binding.is_some()' in host
    assert 'valid_managed_inner_tag(&binding.tag, scope)' in host
    assert 'binding.tenant, binding.target, binding.tag' in host
    assert '[_, mode, port, scope, tenant, target, tag]' in host
    assert '[_, mode, port, scope] if mode == "--host-windows-managed-port"' not in host

def test_gui_does_not_fall_back_to_lab_identity_for_managed_session():
    gui=source(RUST[4]);relay=source(RUST[0]);link=source(RUST[1])
    assert 'args.len() != 11' in gui
    for term in ('--managed-tenant','--managed-target','--managed-tag'):
        assert term in gui and term in relay
    assert 'tenant, endpoint: target, technician: tag' in gui
    assert 'self.managed_context.is_none()' in gui
    assert 'grant.is_some() && managed_context.is_some()' in gui
    assert 'managed request binding requires the native GUI viewer' in relay
    assert 'only the request-bound foreground GUI is permitted' in link
    assert 'managed_pointer_permitted(managed_scope, client.mode())' in gui

def test_unverified_runtime_and_production_claims_are_false():
    gate=json.loads(source('M57_RELEASE_GATES.json'))
    assert gate['status']=='NO-GO'
    assert not gate['signed_hub_media_capability_verified_in_inner_handshake']
    assert not gate['native_rust_compilation_passed']
    assert not gate['production_deployment_approved']
    assert gate['official_hub_origin']=='https://aegis.securegatewaylabs.com'
    assert gate['public_tls_port']==443

@pytest.mark.parametrize('optimized',[False,True])
def test_m57_release_gate_denies_production_even_under_optimized_python(optimized, m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    args=[sys.executable]
    if optimized:args.append('-O')
    args += [str(ROOT/'tools/m57_release_gate.py'),'--root',str(ROOT)]
    good=subprocess.run(args,text=True,capture_output=True,timeout=30)
    assert good.returncode==0,(good.stdout,good.stderr)
    denied=subprocess.run(args+['--require-production'],text=True,capture_output=True,timeout=30)
    assert denied.returncode==3 and 'NO-GO' in denied.stdout

def test_m57_cumulative_rust_inventory_and_legacy_source_hashes(m57_snapshot):
    # Compare the frozen release baseline against its matching sources.
    ROOT=m57_snapshot
    baseline=json.loads(source('M56_SOURCE_BASELINE.json'))
    changed={name for name,h in baseline['rust_files'].items()
        if sha256((ROOT/name).read_bytes()).hexdigest()!=h}
    assert changed==set(RUST)
    for name,expected in baseline['pinned_legacy'].items():
        assert sha256((ROOT/name).read_bytes()).hexdigest()==expected

def test_native_rust_test_cases_are_authored_but_not_claimed_executed():
    assert 'signed_intent_derivation_rejects_scope_session_tenant_and_expiry_substitution' in source(RUST[0])
    assert 'managed_session_tag_is_exact_and_scope_bound' in source(RUST[2])
    assert 'wrong_scope_and_unbound_context_are_rejected' in source(RUST[3])
    assert 'm57_managed_bridge_rejects_unscoped_or_retargeted_inner_session' in source(RUST[4])
