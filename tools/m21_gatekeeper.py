#!/usr/bin/env python3
"""AEGIS M21 acceptance gatekeeper: independently signed runtime evidence.

Do not mistake static source tests or a source-only archive for actual runtime
acceptance. This tool cannot issue/sign receipts, create trust anchors, or approve
production. Evidence signatures must come from independently provisioned keys.

The input policy and its distribution are themselves trust decisions: pin the
policy's SHA-256 in a trusted release process outside this repository.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from release_sanity import root_fingerprint
import sys

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    InvalidSignature = None

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    'G0': ('cargo_lock_review', 'windows_native_build', 'rustfmt', 'strict_clippy',
           'native_tests', 'wasm_build', 'wasm_clippy', 'go_patched_toolchain'),
    'G1': ('device_identity_possession', 'signed_grant_scope', 'host_consent',
           'durable_replay', 'durable_revocation', 'cross_tenant_denial', 'key_rotation'),
    'G2': ('two_distinct_windows_machines', 'real_desktop_frames', 'consented_view',
           'consented_input', 'local_stop', 'lock_uac_denial', 'disconnect_revoke'),
    'G3': ('browser_login', 'edge_control', 'chrome_control', 'firefox_control',
           'encrypted_frames', 'browser_input', 'browser_revocation'),
    'G4': ('session_zero_isolation', 'acl_authenticated_ipc', 'user_session_switch',
           'unattended_policy', 'lock_secure_desktop_denial', 'reboot_reconnect'),
    'G5': ('enrollment_authority', 'persistent_tenant_state', 'jwks_rotation',
           'two_node_consensus', 'relay_failover', 'backup_restore', 'audit_export'),
    'G6': ('signed_full_installer', 'signed_host_installer', 'portable_quicksupport',
           'install_uninstall', 'repair_upgrade', 'rollback_reboot', 'certificate_rotation'),
    'G7': ('selfhosted_e2e', 'hybrid_e2e', 'saas_e2e', 'multi_tenant_isolation',
           'regional_failover', 'slo_latency_bandwidth'),
}
GATE_ROLES = {
    'G0': ('build', 'security'),
    'G1': ('security', 'engineering'),
    'G2': ('qa', 'security'),
    'G3': ('qa', 'security'),
    'G4': ('qa', 'security'),
    'G5': ('security', 'sre'),
    'G6': ('build', 'qa'),
    'G7': ('sre', 'security'),
}
MAX_EVIDENCE = 16 << 20


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('utf-8')


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as src:
        for chunk in iter(lambda: src.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path) -> dict:
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_EVIDENCE:
        raise ValueError('evidence missing, linked, or oversized')
    def reject_duplicates(pairs):
        result={}
        for key,value in pairs:
            if key in result: raise ValueError(f'duplicate JSON field: {key}')
            result[key]=value
        return result
    data = json.loads(path.read_text(encoding='utf-8'),object_pairs_hook=reject_duplicates)
    if not isinstance(data, dict):
        raise ValueError('evidence root must be an object')
    return data


def strict_time(s: str) -> datetime:
    if not isinstance(s, str) or not s.endswith('Z'):
        raise ValueError('timestamps must be UTC with a Z suffix')
    date = datetime.fromisoformat(s[:-1] + '+00:00')
    if date.tzinfo != timezone.utc:
        raise ValueError('UTC timestamp expected')
    return date


def valid_hash(h: str) -> bool:
    return isinstance(h, str) and re.fullmatch('[0-9a-f]{64}', h) is not None


def load_trust_policy(path: Path) -> dict:
    policy = read_json(path)
    if policy.get('schema') != 'aegis.trusted-release-attestors.v1':
        raise ValueError('unrecognized trust policy schema')
    if not policy.get('source_fingerprint') or not valid_hash(policy['source_fingerprint']):
        raise ValueError('release policy must pin a source fingerprint')
    if policy['source_fingerprint'] != root_fingerprint():
        raise ValueError('trust policy source fingerprint differs from checked-out AEGIS source')
    if not isinstance(policy.get('signers'), list) or not policy['signers']:
        raise ValueError('independently trusted signers not provisioned')
    seen = set()
    for signer in policy['signers']:
        if not isinstance(signer, dict) or set(signer) != {'key_id', 'role', 'public_key_pem'}:
            raise ValueError('invalid attestor record')
        if signer['role'] not in {'build','security','engineering','qa','sre'} or not re.fullmatch('[a-zA-Z0-9._-]{3,80}', signer['key_id']):
            raise ValueError('invalid attestor identity or role')
        if signer['key_id'] in seen:
            raise ValueError('duplicate trusted key id')
        seen.add(signer['key_id'])
        if InvalidSignature is None:
            raise ValueError('cryptography is required to verify release attestations')
        pub = serialization.load_pem_public_key(signer['public_key_pem'].encode('ascii'))
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP384R1):
            raise ValueError('only P-384 ECDSA release signer keys are accepted')
    return policy


def verify_attestation(payload: dict, policy: dict, evidence_root: Path, now: datetime) -> tuple[str, str]:
    if payload.get('schema') != 'aegis.gate-attestation.v1':
        raise ValueError('unsupported attestation schema')
    gate = payload.get('gate')
    if gate not in REQUIRED:
        raise ValueError('invalid release gate')
    if payload.get('source_fingerprint') != policy['source_fingerprint']:
        raise ValueError('attestation source fingerprint mismatch')
    if payload.get('result') != 'PASS':
        raise ValueError('attestation does not affirm PASS')
    if not isinstance(payload.get('machine_ids'), list) or not payload['machine_ids'] or any(not isinstance(n,str) or not re.fullmatch('[a-zA-Z0-9._-]{4,128}',n) for n in payload['machine_ids']):
        raise ValueError('machine identity evidence missing')
    if gate == 'G2' and len(set(payload['machine_ids'])) < 2:
        raise ValueError('G2 requires two distinct Windows machines')
    if gate in {'G3','G7'} and len(set(payload['machine_ids'])) < 2:
        raise ValueError('browser/WAN acceptance requires independently identified endpoints')
    started = strict_time(payload.get('started_utc'))
    finished = strict_time(payload.get('finished_utc'))
    if started > finished or finished > now or (now-finished).days > 30:
        raise ValueError('invalid or stale acceptance window')
    tests = payload.get('tests')
    if not isinstance(tests, list) or len(tests) != len(REQUIRED[gate]):
        raise ValueError('acceptance test inventory missing or incomplete')
    observed = set()
    for item in tests:
        if not isinstance(item, dict) or set(item) != {'id','result','artifact','sha256'}:
            raise ValueError('invalid signed test record')
        if item['id'] in observed or item['result'] != 'PASS':
            raise ValueError('duplicate or nonpassing acceptance case')
        observed.add(item['id'])
        rel = item['artifact']
        if not isinstance(rel, str) or not rel or '\\' in rel or rel.startswith('/'):
            raise ValueError('unsafe evidence artifact name')
        candidate = evidence_root / rel
        file = candidate.resolve()
        if candidate.is_symlink() or not file.is_relative_to(evidence_root.resolve()) or not file.is_file() or file.stat().st_size > MAX_EVIDENCE:
            raise ValueError('evidence artifact path invalid')
        if not valid_hash(item['sha256']) or sha_file(file) != item['sha256']:
            raise ValueError('evidence artifact checksum mismatch')
    if observed != set(REQUIRED[gate]):
        raise ValueError('required acceptance cases missing')
    key_id = payload.get('signer_key_id')
    signer = next((s for s in policy['signers'] if s['key_id'] == key_id), None)
    if signer is None:
        raise ValueError('untrusted release signer')
    signature_text = payload.get('signature_b64')
    if not isinstance(signature_text, str) or len(signature_text)>300:
        raise ValueError('missing signature')
    try:
        signature = base64.b64decode(signature_text,validate=True)
        base = {k:v for k,v in payload.items() if k != 'signature_b64'}
        pub = serialization.load_pem_public_key(signer['public_key_pem'].encode('ascii'))
        pub.verify(signature, canonical(base), ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError, TypeError) as e:
        raise ValueError('attestation signature rejected') from e
    return gate, signer['role']


def assess(evidence_root: Path, policy: dict | None, now: datetime) -> dict:
    result = {g: {'status':'NOT_ACCEPTED','missing_roles':list(GATE_ROLES[g]),'observed_roles':[],'invalid_evidence':[],'required_cases':list(REQUIRED[g])} for g in REQUIRED}
    if policy is None:
        return {'gates':result, 'production_release':'NO_GO', 'reason':'trusted independent attestors not provisioned; cannot accept unsigned self-reports'}
    for path in sorted(evidence_root.glob('*.json')):
        try:
            data = read_json(path)
            gate, role = verify_attestation(data, policy, evidence_root, now)
            if role not in GATE_ROLES[gate]:
                raise ValueError('signer role is not authorized to attest this gate')
            if role in result[gate]['observed_roles']:
                raise ValueError('duplicate signer role on gate')
            result[gate]['observed_roles'].append(role)
        except (OSError, ValueError, KeyError) as exc:
            # A malformed/foreign JSON file must not silently become a PASS.
            for g in result:
                result[g]['invalid_evidence'].append(f'{path.name}: {exc}')
    for gate, info in result.items():
        info['missing_roles'] = [role for role in GATE_ROLES[gate] if role not in info['observed_roles']]
        if not info['missing_roles'] and not info['invalid_evidence']:
            info['status'] = 'EVIDENCE_COMPLETE_PENDING_FINAL_REVIEW'
    return {'gates':result, 'production_release':'NO_GO',
            'reason':'Signed gate evidence only qualifies for independent release review; this tool cannot self-approve production'}


def main() -> int:
    parser = argparse.ArgumentParser(description='AEGIS G0-G7 independent signed acceptance check: NO automatic production approval')
    parser.add_argument('--trusted-signers',default='',help='out-of-band trusted P-384 attestors policy JSON; do not create from self-signed local evidence')
    parser.add_argument('--evidence',default='quality/gate-evidence',help='directory with separately signed gate receipt JSON and referenced files')
    parser.add_argument('--output',default='quality/gate-assessment-m21.json')
    options = parser.parse_args()
    policy = None
    policy_hash = ''
    if options.trusted_signers:
        try:
            path=Path(options.trusted_signers).resolve()
            policy=load_trust_policy(path)
            policy_hash=sha_file(path)
        except (OSError, ValueError, KeyError) as err:
            print(f'ERROR: Trust policy invalid: {err}', file=sys.stderr)
            return 2
    data=assess(Path(options.evidence).resolve(),policy,datetime.now(timezone.utc))
    data.update({'schema':'aegis.m21.release-gates.v1', 'generated_utc':datetime.now(timezone.utc).isoformat(),
                 'trust_policy_sha256':policy_hash, 'gate_count':8,
                 'review_required':'Two independently trusted roles per gate plus final commercial authorization'} )
    dest=Path(options.output).resolve();dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f'AEGIS G0-G7 release assessment: NO_GO; evidence written to {dest}')
    return 1

if __name__=='__main__':
    raise SystemExit(main())
