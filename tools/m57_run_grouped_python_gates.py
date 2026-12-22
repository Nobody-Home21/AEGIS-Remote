#!/usr/bin/env python3
"""Run source/Python lab regressions in disjoint bounded groups.

Never interpret completion as Rust compilation or live Windows integration.
Each group runs independent pytest files with a hard timeout, its own log
and JUnit data, avoiding the inherited monolithic pytest teardown hang.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
from xml.etree import ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]

def main()->int:
 parser=argparse.ArgumentParser()
 parser.add_argument('--report-dir',type=Path,required=True)
 parser.add_argument('--groups',type=int,default=8)
 parser.add_argument('--only',type=int,default=None)
 parser.add_argument('--timeout',type=int,default=75)
 args=parser.parse_args()
 if args.groups<1 or args.groups>64 or args.timeout<20 or args.timeout>300:
  parser.error('unsafe partition count or timeout')
 files=sorted((ROOT/'quality/tests').glob('test_*.py'))
 partitions=[files[i::args.groups] for i in range(args.groups)]
 report=args.report_dir.resolve();report.mkdir(parents=True,exist_ok=True)
 records=[]
 for index,group in enumerate(partitions):
  if args.only is not None and index!=args.only:continue
  if not group:continue
  xml=report/f'm57_group_{index:02d}.xml'
  cmd=[sys.executable,'-m','pytest','-q','--disable-warnings','--tb=short',
       f'--junitxml={xml}',*[str(x.relative_to(ROOT)) for x in group]]
  start=time.monotonic()
  try:
   result=subprocess.run(cmd,cwd=ROOT,text=True,stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT,timeout=args.timeout)
   output=result.stdout or ''; status='completed' if result.returncode==0 else 'FAILED'
   returncode=result.returncode
  except subprocess.TimeoutExpired as exc:
   output=(exc.stdout or b'')
   if isinstance(output,bytes):output=output.decode('utf-8','replace')
   status='TIMED_OUT';returncode=124
  log=report/f'm57_group_{index:02d}.log';log.write_text(output)
  counts={'tests':0,'failures':0,'errors':0,'skipped':0}
  if xml.is_file():
   tree=ET.parse(xml).getroot()
   suites=[tree] if tree.tag=='testsuite' else list(tree.findall('testsuite'))
   for suite in suites:
    for key in counts:counts[key]+=int(suite.get(key,'0'))
  summary={'group':index,'source_files':[p.relative_to(ROOT).as_posix() for p in group],
       'command':cmd,'status':status,'exit_code':returncode,
       'elapsed_seconds':round(time.monotonic()-start,2),**counts,
       'log':str(log),'junit_xml':str(xml)}
  records.append(summary)
  print(f"M57 group {index}: {status} {counts} {summary['elapsed_seconds']} seconds",flush=True)
 out=report/('m57_grouped_summary.json' if args.only is None else f'm57_group_{args.only:02d}_summary.json')
 out.write_text(json.dumps({'classification':'Python and source checks only; native Rust unverified',
                            'total_groups':args.groups,'selected_groups':len(records),
                            'groups':records},indent=2)+'\n')
 return 0 if records and all(r['status']=='completed' for r in records) else 1

if __name__=='__main__':raise SystemExit(main())
