"""M12 source and packaging preflight; never mislabels static checks as Rust tests."""
from __future__ import annotations
from datetime import datetime, timezone
import json, re, shutil, subprocess, sys, tomllib
from pathlib import Path
from xml.etree import ElementTree
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'quality/validation-m12.json'

def scan_rust():
    try:
        from pygments import lex
        from pygments.lexers import RustLexer
        from pygments.token import Error, Punctuation
    except ImportError:
        return {'status':'BLOCKED','reason':'Pygments unavailable'}
    problems=[]
    rust=list((ROOT/'crates').glob('*/src/**/*.rs'))
    closer={')':'(',']':'[','}':'{'}
    for f in rust:
        stack=[]
        for kind,token in lex(f.read_text('utf-8'),RustLexer()):
            if kind in Error:problems.append(f'{f.relative_to(ROOT)}: invalid token {token!r}')
            if kind not in Punctuation:continue
            for c in token:
                if c in '([{':stack.append(c)
                if c in ')]}':
                    if not stack or stack.pop()!=closer[c]:
                        problems.append(f'{f.relative_to(ROOT)}: incorrect closer {c}')
        if stack:problems.append(f'{f.relative_to(ROOT)}: unclosed delimiters')
    return {'status':'PASS' if not problems else 'FAIL','rust_source_files':len(rust),
            'problems':problems[:50],
            'limitations':'Lexical delimiter scan; not Rust parsing, typechecking or compilation.'}

def main():
    p=subprocess.run([sys.executable,'-m','pytest','-q','quality/tests'],cwd=ROOT,
                     capture_output=True,text=True,timeout=100)
    tested=re.search(r'(\d+) passed',p.stdout)
    skipped=re.search(r'(\d+) skipped',p.stdout)
    lex=scan_rust()
    deps={name:bool(shutil.which(name)) for name in ('cargo','rustc','wix','dotnet')}
    try:
        version=tomllib.loads((ROOT/'Cargo.toml').read_text())['workspace']['package']['version']
        ElementTree.parse(ROOT/'installer/Product.wxs')
        ElementTree.parse(ROOT/'installer/Bundle.wxs')
        schema='PASS'
    except Exception as e:schema=f'FAIL: {e}'
    report={
        'product':'AEGIS Remote Rust M12 v3.0.0',
        'created_utc':datetime.now(timezone.utc).isoformat(),
        'classification':'SOURCE_ONLY_EXPERIMENTAL_NOT_PRODUCTION',
        'actual_rust_compile_status':'NOT_EXECUTED' if not deps['cargo'] else 'AVAILABLE_NOT_EXECUTED',
        'actual_rust_tests_status':'NOT_EXECUTED',
        'rust_toolchain':deps,
        'workspace_version':version if schema=='PASS' else 'invalid',
        'source_contract_tests':{
            'status':'PASS' if p.returncode==0 else 'FAIL',
            'passed':int(tested.group(1)) if tested else 0,
            'skipped':int(skipped.group(1)) if skipped else 0,
            'output':p.stdout[-2300:],'errors':p.stderr[-1800:]},
        'lexical_rust_source':lex,
        'manifest_formats':schema,
        'windows_windows_cross_machine_test':'NOT_EXECUTED',
        'real_browser_wss_media_test':'NOT_IMPLEMENTED',
        'windows_service_tray_msi_test':'NOT_EXECUTED',
        'multi_idp_production_test':'NOT_EXECUTED',
        'production_hosting_modes':'NOT_IMPLEMENTED',
        'real_msi_or_exe_built':False,
        'synthetic_loopback_rust_unit_tests':'DECLARED_NOT_EXECUTED',
        'm12_rust_source_components':['aegis-attended','aegis-relay','aegis-browser-session'],
    }
    OUT.write_text(json.dumps(report,indent=2)+'\n')
    print(p.stdout)
    print('Rust source lexer:',lex['status'],lex.get('rust_source_files'))
    print('Cargo availability:',deps['cargo'],'; WiX availability:',deps['wix'])
    print('Report:',OUT)
    return 0 if p.returncode==0 and lex['status']=='PASS' and schema=='PASS' else 1
if __name__=='__main__':sys.exit(main())
