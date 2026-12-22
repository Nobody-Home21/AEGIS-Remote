#!/usr/bin/env python3
"""Evidence completeness gate; NEVER interprets self-asserted JSON as runtime proof.

Runs without Rust so auditors can identify missing evidence before a release.
Passing this administrative gate is necessary but NOT sufficient for production;
independent, trustworthy results and security review remain mandatory.
"""
import argparse, hashlib, json, pathlib, sys
GATES={
 'G0':('windows_cargo_test','linux_core_test','wasm_build','rustfmt','clippy'),
 'G1':('grant_end_to_end','host_revocation','security_review','key_rotation'),
 'G2':('windows_host_capture','windows_controller_view','input_consent','lock_revocation','negative_cases'),
 'G3':('browser_wss','browser_decryption','browser_input','browser_revocation','browser_cross_browser'),
 'G4':('service_prelogin','broker_acl','session_isolation','unattended_policy','secure_desktop_denial'),
 'G5':('enrollment_proof','persistent_authority','jwks_rotation','tenant_isolation','ha_relay_failover'),
 'G6':('signed_msi','signed_setup','install_upgrade','repair_uninstall','rollback_reboot'),
 'G7':('self_hosted','hybrid_relay','cloud_hosted','backup_restore','mode_failover'),
}

def assess(evidence, evidence_root):
    details={}; errors=[]
    if not isinstance(evidence,dict):return False,{},['Evidence must be an object']
    for gate,names in GATES.items():
        results={}; details[gate]=results
        records=evidence.get(gate,{})
        if not isinstance(records,dict):records={}
        for item in names:
            record=records.get(item,{})
            err='missing evidence'
            if isinstance(record,dict) and record.get('result')=='PASS':
                path=record.get('path')
                digest=record.get('sha256')
                if not isinstance(path,str) or not path or pathlib.PurePosixPath(path).is_absolute() or '..' in pathlib.PurePosixPath(path).parts:
                    err='path must be relative and confined to evidence directory'
                elif not isinstance(digest,str) or len(digest)!=64 or not all(x in '0123456789abcdef' for x in digest):
                    err='invalid SHA256 digest'
                else:
                    file=evidence_root/path
                    try:
                        if file.is_symlink() or not file.is_file():err='artifact absent or symlink'
                        elif file.stat().st_size > 64*1024*1024:err='artifact exceeds evidence-size budget'
                        elif hashlib.sha256(file.read_bytes()).hexdigest()!=digest:err='artifact checksum mismatch'
                        else:err='evidence FILE PRESENT (human/runtime verification still required)'
                    except OSError:err='evidence unreadable'
            results[item]={'present_and_hash_matched':err.startswith('evidence FILE PRESENT'), 'detail':err}
            if not results[item]['present_and_hash_matched']:errors.append(f'{gate}/{item}: {err}')
    present=all(x['present_and_hash_matched'] for items in details.values() for x in items.values())
    # A checksum only protects a file from accidental mismatch; it does not
    # prove test execution, machine provenance, correctness or reviewer trust.
    return present,details,errors

def main(argv=None):
    a=argparse.ArgumentParser()
    a.add_argument('--evidence',type=pathlib.Path,default=pathlib.Path('quality/G0-G7_EVIDENCE.json'))
    a.add_argument('--output',type=pathlib.Path)
    args=a.parse_args(argv)
    try: proof=json.loads(args.evidence.read_text('utf-8'))
    except (OSError,ValueError) as exc: proof={'_error':str(exc)}
    present,details,errors=assess(proof,args.evidence.parent)
    result={'version':'3.6.0','gate_checks':details,'artifacts_complete':present,
        'independent_runtime_verified':False,'production_ready':False,
        'decision':'NO_GO', 'missing_or_invalid':errors,
        'note':'File hashes cannot authenticate test execution; independent external attestation and security review required.'}
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n','utf-8')
    print('RELEASE NO-GO; evidence complete:',present,'missing:',len(errors))
    return 1
if __name__=='__main__':sys.exit(main())
