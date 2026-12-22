"""Executable signed-evidence and release-gate negative cases.

Test keys are ephemeral and never distributed. No test key is a release attestor.
"""
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest

crypto=pytest.importorskip('cryptography')
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import m21_gatekeeper as k


def test_no_policy_is_always_no_go(tmp_path):
    out=k.assess(tmp_path,None,datetime.now(timezone.utc))
    assert out['production_release']=='NO_GO'
    assert all(row['status']=='NOT_ACCEPTED' for row in out['gates'].values())
    assert set(out['gates'])==set(k.REQUIRED)


def create_keys(roles=('build','security')):
    private={r:ec.generate_private_key(ec.SECP384R1()) for r in roles}
    policy={'schema':'aegis.trusted-release-attestors.v1','source_fingerprint':k.root_fingerprint(),
        'signers':[{'key_id':f'test-{role}', 'role':role,
                    'public_key_pem':private[role].public_key().public_bytes(
                        serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode('ascii')}
                   for role in roles]}
    return private,policy


def attestation(tmp_path, gate, key, role, source, two=True):
    artifact=tmp_path/f'{gate}-{role}.log'
    artifact.write_text(f'EXAMPLE synthetic test receipt {gate} {role}; not production acceptance\n')
    now=datetime.now(timezone.utc)
    report={'schema':'aegis.gate-attestation.v1','gate':gate,
        'source_fingerprint':source,'result':'PASS', 'signer_key_id':f'test-{role}',
        'machine_ids':['windows-host-01','windows-tech-02'] if two else ['windows-host-01'],
        'started_utc':(now-timedelta(minutes=5)).isoformat().replace('+00:00','Z'),
        'finished_utc':(now-timedelta(minutes=1)).isoformat().replace('+00:00','Z'),
        'tests':[{'id':x, 'result':'PASS','artifact':artifact.name,'sha256':k.sha_file(artifact)} for x in k.REQUIRED[gate]]}
    sig=key.sign(k.canonical(report),ec.ECDSA(hashes.SHA384()))
    report['signature_b64']=base64.b64encode(sig).decode('ascii')
    return report,artifact


def test_tampered_signature_and_artifact_are_rejected(tmp_path):
    keys,policy=create_keys()
    data,file=attestation(tmp_path,'G0',keys['build'],'build',policy['source_fingerprint'])
    assert k.verify_attestation(data,policy,tmp_path,datetime.now(timezone.utc))==('G0','build')
    altered=dict(data)
    altered['result']='FAIL'
    with pytest.raises(ValueError,match='(PASS|signature)'):
        k.verify_attestation(altered,policy,tmp_path,datetime.now(timezone.utc))
    file.write_text('tampered test artifact\n')
    with pytest.raises(ValueError,match='checksum mismatch'):
        k.verify_attestation(data,policy,tmp_path,datetime.now(timezone.utc))


def test_g0_requires_two_independent_roles_and_never_go(tmp_path):
    keys,policy=create_keys()
    first,_=attestation(tmp_path,'G0',keys['build'],'build',policy['source_fingerprint'])
    (tmp_path/'build-g0.json').write_text(json.dumps(first))
    result=k.assess(tmp_path,policy,datetime.now(timezone.utc))
    assert result['gates']['G0']['status']=='NOT_ACCEPTED'
    assert result['gates']['G0']['missing_roles']==['security']
    second,_=attestation(tmp_path,'G0',keys['security'],'security',policy['source_fingerprint'])
    (tmp_path/'security-g0.json').write_text(json.dumps(second))
    result=k.assess(tmp_path,policy,datetime.now(timezone.utc))
    assert result['gates']['G0']['status']=='EVIDENCE_COMPLETE_PENDING_FINAL_REVIEW'
    assert result['production_release']=='NO_GO'
    assert result['gates']['G2']['status']=='NOT_ACCEPTED'


def test_distinct_windows_machines_required_for_g2(tmp_path):
    keys,policy=create_keys(('qa','security'))
    evidence,_=attestation(tmp_path,'G2',keys['qa'],'qa',policy['source_fingerprint'],two=False)
    with pytest.raises(ValueError,match='two distinct Windows machines'):
        k.verify_attestation(evidence,policy,tmp_path,datetime.now(timezone.utc))


def test_missing_test_and_replay_scope_not_accepted(tmp_path):
    keys,policy=create_keys()
    evidence,_=attestation(tmp_path,'G1',keys['security'],'security',policy['source_fingerprint'])
    evidence['tests'].pop()
    with pytest.raises(ValueError,match='test inventory'):
        k.verify_attestation(evidence,policy,tmp_path,datetime.now(timezone.utc))
    evidence,_=attestation(tmp_path,'G0',keys['security'],'security',policy['source_fingerprint'])
    evidence['source_fingerprint']='0'*64
    with pytest.raises(ValueError,match='fingerprint'):
        k.verify_attestation(evidence,policy,tmp_path,datetime.now(timezone.utc))


def test_reject_duplicate_json_fields_and_symlink(tmp_path):
    p=tmp_path/'duplicate.json'
    p.write_text('{"result":"FAIL","result":"PASS"}')
    with pytest.raises(ValueError,match='duplicate JSON'):
        k.read_json(p)
    external=tmp_path/'external.txt'
    external.write_text('secret')
    alias=tmp_path/'symlink.json'
    try:alias.symlink_to(external)
    except OSError: return
    with pytest.raises(ValueError,match='linked'):
        k.read_json(alias)


def test_missing_trust_policy_keys_rejected(tmp_path):
    p=tmp_path/'untrusted.json'
    p.write_text(json.dumps({'schema':'aegis.trusted-release-attestors.v1',
        'source_fingerprint':k.root_fingerprint(),'signers':[]}))
    with pytest.raises(ValueError,match='signers not provisioned'):
        k.load_trust_policy(p)
