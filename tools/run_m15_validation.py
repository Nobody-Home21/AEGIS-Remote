"""M15 artifact preflight: structural tests, source lexing, manifest checks.
This deliberately never claims native Rust compilation, Windows acceptance
or security validation without actual build/runtime evidence."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import json, re, shutil, subprocess, sys, tomllib
from xml.etree import ElementTree

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'quality/validation-m15.json'

def rust_lexical_scan():
    try:
        from pygments import lex
        from pygments.lexers import RustLexer
        from pygments.token import Error, Punctuation
    except ImportError as exc:
        return {'status':'BLOCKED','reason':str(exc)}
    closer={')':'(',']':'[','}':'{'}
    issues=[]
    rust=sorted((ROOT/'crates').glob('*/src/**/*.rs'))
    for path in rust:
        stack=[]
        for kind, token in lex(path.read_text('utf8'), RustLexer()):
            if kind in Error:issues.append(f'{path.relative_to(ROOT)}: token {token!r}')
            if kind not in Punctuation:continue
            for ch in token:
                if ch in '([{':stack.append(ch)
                elif ch in ')]}':
                    if not stack or stack.pop()!=closer[ch]:
                        issues.append(f'{path.relative_to(ROOT)}: unexpected {ch}')
        if stack:issues.append(f'{path.relative_to(ROOT)}: unbalanced brackets')
    return {'status':'PASS' if not issues else 'FAIL',
            'source_files_scanned':len(rust), 'issues':issues[:60],
            'limitation':'Lexical scan only; no parsing, macro expansion, type checking or compiler.'}

def main():
    result=subprocess.run([sys.executable,'-m','pytest','-q','quality/tests'],
        cwd=ROOT,capture_output=True,text=True,timeout=120)
    count=re.search(r'(\d+) passed',result.stdout)
    lex=rust_lexical_scan()
    deps={tool:bool(shutil.which(tool)) for tool in ('cargo','rustc','wix','dotnet')}
    try:
        version=tomllib.loads((ROOT/'Cargo.toml').read_text())['workspace']['package']['version']
        for manifest in (ROOT/'crates').glob('*/Cargo.toml'):
            tomllib.loads(manifest.read_text())
        ElementTree.parse(ROOT/'installer/Product.wxs')
        ElementTree.parse(ROOT/'installer/Bundle.wxs')
        for config in (ROOT/'deploy').glob('*.json'):
            json.loads(config.read_text())
        schemas='PASS'
    except Exception as exc:
        schemas=f'FAIL: {exc}'
    report={
      'product':'AEGIS Remote Rust M15 v3.3.0',
      'generated_utc':datetime.now(timezone.utc).isoformat(),
      'classification':'SOURCE_ONLY_EXPERIMENTAL_NOT_PRODUCTION',
      'workspace_version':version if schemas=='PASS' else None,
      'cargo_lock_present':(ROOT/'Cargo.lock').is_file(),
      'rust_toolchain':deps,
      'rust_compiled_here':False,
      'rust_test_run_here':False,
      'windows_msi_or_exe_built':False,
      'native_source_contract_tests':{'status':'PASS' if result.returncode==0 else 'FAIL',
          'passed':int(count.group(1)) if count else 0,
          'stdout':result.stdout[-4500:],'stderr':result.stderr[-3000:]},
      'rust_source_lexical':lex,
      'source_manifests':schemas,
      'manual_windows_two_machine_test':'NOT_EXECUTED',
      'browser_live_remote_control':'NOT_IMPLEMENTED',
      'service_broker_and_unattended':'NOT_IMPLEMENTED',
      'coordinator_enrollment_storage_ha':'NOT_IMPLEMENTED',
      'hosting_modes_production':'NOT_IMPLEMENTED',
      'windows_installer_install_repair_uninstall':'NOT_EXECUTED',
      'source_features':['opt-in single-writer restart-durable pending-session snapshot (LAB ONLY)',
          'bounded viewer frame and command queues with displayed-frame input binding',
          'Windows MSI 3010 reboot-pending acceptance blocker',
          'shared native/WASM encrypted transcript-bound pairing proof (SOURCE ONLY)',
          'forged public-verifier denial and fixed HMAC known-answer Rust tests (not yet executed)',
          'host CLI EOF deny and synthetic control restriction',
          'explicit opt-in private-lab exact peer allowlist',
          'Rust eframe attended viewer source','consented pointer/click source',
          'JWK algorithm/strength preflight','strict Windows and CI gates'],
      'critical_blockers':['No rustc or Cargo in packaging environment',
          'Cargo.lock missing; must be generated and reviewed',
          'No Windows 2-VM runtime acceptance',
          'No independent cryptographic review of experimental pairing/grant',
          'No live browser transport, Session-0 broker, production coordinator enrollment/HA, signed binaries']
    }
    OUT.write_text(json.dumps(report,indent=2)+'\n')
    print(result.stdout)
    print('Rust lexical source scan:',lex['status'],lex.get('source_files_scanned'))
    print('Manifests:',schemas,'; actual Rust compiler available:',deps['rustc'])
    print('Evidence:',OUT)
    return 0 if result.returncode==0 and lex['status']=='PASS' and schemas=='PASS' else 1

if __name__=='__main__':sys.exit(main())
