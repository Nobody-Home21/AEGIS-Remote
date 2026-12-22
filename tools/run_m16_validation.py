"""M16 source preflight only. No claims of compiled Rust, Windows tests or release readiness."""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from xml.etree import ElementTree
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'quality/validation-m16.json'

def lexical_scan():
    try:
        from pygments import lex
        from pygments.lexers import RustLexer
        from pygments.token import Error, Punctuation
    except ImportError as ex:
        return {'status':'BLOCKED','issue':str(ex)}
    pairs={')':'(',']':'[','}':'{'}
    errors=[]
    rust=list(sorted((ROOT/'crates').glob('*/src/**/*.rs')))
    for path in rust:
        stack=[]
        for kind,value in lex(path.read_text('utf8'), RustLexer()):
            if kind in Error: errors.append(f'{path.relative_to(ROOT)}: error token {value!r}')
            if kind not in Punctuation:continue
            for ch in value:
                if ch in '([{':stack.append(ch)
                elif ch in ')]}':
                    if not stack or stack.pop()!=pairs[ch]:
                        errors.append(f'{path.relative_to(ROOT)}: mismatched {ch}')
        if stack:errors.append(f'{path.relative_to(ROOT)}: unclosed delimiters')
    return {'status':'PASS' if not errors else 'FAIL',
        'source_files_scanned':len(rust),'errors':errors[:80],
        'limitation':'Pygments tokenization and delimiter checks only; not Rust parsing, type checking, linking or execution.'}

def main():
    run=subprocess.run([sys.executable,'-m','pytest','-q','quality/tests','--disable-warnings'],
        cwd=ROOT,capture_output=True,text=True,timeout=120)
    count=re.search(r'(\d+) passed',run.stdout)
    lexical=lexical_scan()
    found={name:bool(shutil.which(name)) for name in ('cargo','rustc','rustfmt','cargo-clippy','wix','dotnet')}
    issues=[]
    try:
        workspace=tomllib.loads((ROOT/'Cargo.toml').read_text())
        assert workspace['workspace']['package']['version']=='3.4.0'
        members=set(workspace['workspace']['members'])
        assert 'crates/aegis-authorization' in members
        for member in members:
            tomllib.loads((ROOT/member/'Cargo.toml').read_text())
        for f in (ROOT/'deploy').glob('*.json'):
            config=json.loads(f.read_text())
            if config.get('enrolled_devices',None)!=[]:
                raise ValueError(f'Example configuration contains pre-provisioned identities: {f.name}')
        for f in (ROOT/'installer').glob('*.wxs'):
            ElementTree.parse(f)
    except Exception as ex:
        issues.append(str(ex))
    schemas='PASS' if not issues else 'FAIL'
    report={
        'milestone':'M16', 'version':'3.4.0', 'generated_utc':datetime.now(timezone.utc).isoformat(),
        'classification':'SOURCE_ONLY_EXPERIMENTAL_NOT_PRODUCTION',
        'source_contracts':{'status':'PASS' if run.returncode==0 else 'FAIL',
            'passed':int(count.group(1)) if count else 0,
            'stdout':run.stdout[-7000:], 'stderr':run.stderr[-2000:]},
        'rust_source_lexical':lexical,
        'manifests_and_examples':{'status':schemas,'errors':issues},
        'rust_toolchain':found,
        'cargo_lock_present':(ROOT/'Cargo.lock').is_file(),
        'runtime_evidence':{'rust_build':'NOT_EXECUTED','cargo_tests':'NOT_EXECUTED',
            'clippy':'NOT_EXECUTED','rustfmt':'NOT_EXECUTED', 'native_wasm':'NOT_EXECUTED',
            'windows_two_machine_control':'NOT_EXECUTED', 'html5_live':'NOT_IMPLEMENTED',
            'unattended_session_broker':'NOT_IMPLEMENTED',
            'coordinator_key_rotation_ha_relays':'NOT_IMPLEMENTED',
            'windows_msi_exe_sign_install_repair_upgrade':'NOT_EXECUTED',
            'three_hosting_topologies':'NOT_DEPLOYED'},
        'gate_status':{
            'G0':'BLOCKED: no Cargo/rustc available; lockfile not reviewed',
            'G1':'PARTIAL_SOURCE: detached P-384 scoped grant verifier + process-local ledger; not issued/consumed end-to-end',
            'G2':'NOT_RUN: Windows two-machine capture/control acceptance',
            'G3':'NOT_IMPLEMENTED: live HTML5 encrypted browser transport/rendering',
            'G4':'NOT_IMPLEMENTED: Windows Session-0 broker and unattended access',
            'G5':'PARTIAL_SOURCE: admin-provisioned device pins plus schema-2 snapshot; no enrollment/HA/JWKS relay',
            'G6':'PARTIAL_SOURCE: MSI-before-EXE signing corrected; no Windows build/install evidence',
            'G7':'NOT_DEPLOYED: self-hosted, hybrid and cloud production topologies'},
        'changes':['Static administrator-pinned P-384 device identity registry (unknown/disabled denied)',
            'Session persistence schema-2 binds immutable host key SHA-384 + IdP issuer and rejects old snapshots',
            'Host key rotation/disabled device snapshot must fail closed on startup',
            'New P-384 ECDSA signed grant verifier: exact scope, handshake, device pin, role, time',
            'Bounded one-use process-local replay ledger (not durable)',
            'Code-signing order: verify MSI before bundling; separately sign and verify EXE',
            'Windows M16 gate and CI require both MSI and EXE outputs, with Rust tests',
            'M16 gate-by-gate Windows acceptance and operational limitations'],
        'release_decision':'NO_GO',
    }
    OUT.write_text(json.dumps(report,indent=2)+'\n')
    print(run.stdout)
    print('Rust token scan:',lexical.get('status'), lexical.get('source_files_scanned'))
    print('Manifests:',schemas,'; actual compiler available:',found['rustc'])
    print('M16 evidence:',OUT)
    return 0 if run.returncode==0 and lexical['status']=='PASS' and schemas=='PASS' else 1

if __name__=='__main__': sys.exit(main())
