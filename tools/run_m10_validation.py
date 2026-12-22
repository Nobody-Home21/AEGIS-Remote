"""M10 structural source checks (explicitly not Rust builds or Windows tests)."""
from pathlib import Path
import json, subprocess, sys, shutil, re
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'quality/validation-m10.json'

def lexical():
    try:
        from pygments import lex
        from pygments.lexers import RustLexer
        from pygments.token import Error, Punctuation
    except ImportError:
        return {"status":"BLOCKED","reason":"Pygments not installed"}
    paths=list((ROOT/'crates').rglob('*.rs'))
    errors=[]
    for f in paths:
        stack=[]
        for kind,token in lex(f.read_text(),RustLexer()):
            if kind in Error:errors.append(str(f.relative_to(ROOT))+': invalid token')
            if kind not in Punctuation:continue
            for c in token:
                if c in '({[':stack.append(c)
                elif c in ')}]':
                    if not stack or {')':'(', '}':'{', ']':'['}[c]!=stack[-1]:
                        errors.append(str(f.relative_to(ROOT))+': mismatched closer')
                    else: stack.pop()
        if stack:errors.append(str(f.relative_to(ROOT))+': unclosed delimiter')
    return {'status':'PASS' if not errors else 'FAIL','files':len(paths),'errors':errors[:50]}

def main():
    tests=sorted((ROOT/'quality/tests').glob('test_m*.py'))
    run=subprocess.run([sys.executable,'-m','pytest','-q',*[str(p) for p in tests]],
        cwd=ROOT,capture_output=True,text=True,timeout=100)
    match=re.search(r'(\d+) passed',run.stdout)
    lexs=lexical()
    report={
        'product':'AEGIS Remote Rust M10 2.8.0',
        'created_utc':datetime.now(timezone.utc).isoformat(),
        'classification':'SOURCE_ONLY_NOT_PRODUCTION',
        'structural_tests':{'status':'PASS' if run.returncode==0 else 'FAIL',
            'pass_count':int(match.group(1)) if match else 0,
            'stdout':run.stdout[-4000:],'stderr':run.stderr[-1000:]},
        'rust_source_lexical':lexs,
        'actual_cargo_tests':{'status':'NOT_RUN' if not shutil.which('cargo') else 'AVAILABLE_NOT_EXECUTED',
          'rustc':bool(shutil.which('rustc')),'cargo':bool(shutil.which('cargo'))},
        'windows_and_wix':{'status':'NOT_RUN','windows_runtime':False,'msi_built':False,'exe_built':False},
        'real_browser_remote_control':{'status':'NOT_IMPLEMENTED'},
        'real_windows_remote_control':{'status':'NOT_IMPLEMENTED_AS_CONNECTED_PRODUCT'},
        'signed_identity_and_coordinator_production':{'status':'INCOMPLETE'},
        'all_three_hosting_modes_operational':False,
    }
    OUT.write_text(json.dumps(report,indent=2)+'\n')
    print(run.stdout)
    print('Rust lexical',lexs['status'],lexs.get('errors'))
    print('Report',OUT)
    return 0 if run.returncode==0 and lexs['status']!='FAIL' else 1
if __name__=='__main__':sys.exit(main())
