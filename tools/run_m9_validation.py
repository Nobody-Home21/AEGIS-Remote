"""M9 source/contract validation. Does not compile Rust or execute Windows/MSI.

The JSON report explicitly records which release gates are NOT executed.
"""
from __future__ import annotations
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/'quality'/'validation-m9.json'

def run():
    check=['test_m7_structure.py','test_m8_invariants.py','test_m9_release_gates.py']
    cmd=[sys.executable,'-m','pytest','-q']+[str(ROOT/'quality'/'tests'/x) for x in check]
    result=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True,timeout=45,check=False)
    count=0
    import re
    matches=re.findall(r'(\d+) passed',result.stdout)
    if matches:count=int(matches[-1])
    lexical={'tool':'pygments RustLexer','status':'UNAVAILABLE','files':0,'errors':None}
    try:
        from pygments import lex
        from pygments.lexers import RustLexer
        from pygments.token import Punctuation,Error
        files=list((ROOT/'crates').rglob('*.rs'))
        errors=[]
        for f in files:
            stack=[]
            for kind,token in lex(f.read_text(encoding='utf-8'),RustLexer()):
                if kind in Error: errors.append(f'{f.relative_to(ROOT)}: unknown lexical token')
                if kind not in Punctuation:continue
                for c in token:
                    if c in '({[':stack.append(c)
                    elif c in ')}]':
                        if not stack or {'}':'{',')':'(',']':'['}[c]!=stack[-1]:
                            errors.append(f'{f.relative_to(ROOT)}: unmatched {c}')
                        else:stack.pop()
            if stack:errors.append(f'{f.relative_to(ROOT)}: unclosed delimiters {stack}')
        lexical={'tool':'pygments RustLexer','status':'PASS' if not errors else 'FAIL',
                 'files':len(files),'errors':errors}
    except ImportError: pass
    report={
      'artifact':'AEGIS Remote Rust M9 v2.7',
      'generated_at_utc':datetime.now(timezone.utc).isoformat(),
      'classification':'SOURCE_ONLY_NOT_PRODUCTION',
      'source_contract_tests':{'status':'PASS' if result.returncode==0 else 'FAIL',
                               'executed_tests_passed':count,'command':' '.join(cmd),
                               'stdout':result.stdout[-3500:],'stderr':result.stderr[-1000:]},
      'rust_lexical_check':lexical,
      'compiler_check':{'status':'BLOCKED','rustc_available':bool(shutil.which('rustc')),
                        'cargo_available':bool(shutil.which('cargo')),
                        'reason':'Rust toolchain absent; Cargo build and Rust unit tests NOT run'},
      'msi_compiler_check':{'status':'BLOCKED','wix_available':bool(shutil.which('wix')),
                           'reason':'WiX/Windows toolchain unavailable; no MSI or Setup EXE built'},
      'windows_runtime':{'status':'NOT_RUN','service':False,'tray':False,
                         'installer':False,'capture':False,'input':False},
      'browser_remote_session':{'status':'NOT_IMPLEMENTED'},
      'security_note':'Existing Rust service reports remote_ready=false. No Rust remote-control transport.',
    }
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    OUTPUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(result.stdout.strip())
    print('Rust lexical:',lexical['status'],'files:',lexical['files'])
    print('Rust compiler: BLOCKED; WiX: BLOCKED; Windows: NOT_RUN')
    print('Report:',OUTPUT)
    return 0 if (result.returncode==0 and lexical['status']!='FAIL') else 1

if __name__=='__main__':sys.exit(run())
