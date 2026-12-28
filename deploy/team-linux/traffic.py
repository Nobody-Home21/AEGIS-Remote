"""Read-only local AEGIS request viewer. No network or external dependencies."""
import argparse
import collections
import ipaddress
import json
import subprocess
import sys

def records(stream):
    for line in stream:
        if len(line)>4096 or not line.startswith('{'):
            continue
        try:
            item=json.loads(line)
            if not isinstance(item,dict) or item.get('source')!='aegis':
                continue
            event=item.get('event')
            if event not in ('request','transport','listener','queue_overflow'):
                continue
            row={k:item[k] for k in ('utc','event','peer','via','country','internal','method','route','status','reason','detail','elapsed_ms','dropped') if k in item}
            if any(type(v) not in (int,bool,str) for v in row.values()):
                continue
            if event in ('request','transport'):
                row['peer']=str(ipaddress.ip_address(row['peer']))
                if 'via' in row:row['via']=str(ipaddress.ip_address(row['via']))
                if 'country' in row and row['country']!='unknown' and not (isinstance(row['country'],str) and len(row['country'])==2 and row['country'].isascii() and row['country'].isalpha()):continue
            yield row
        except (TypeError,ValueError,KeyError,RecursionError):
            continue

def render(stream,args):
    counts={k:collections.Counter() for k in ('peer','reason','detail','route','status')}
    total=lost=0
    capped=False
    for row in records(stream):
        if row['event']=='queue_overflow':
            if type(row.get('dropped')) is int:
                lost+=row['dropped']
        elif ((args.peer and row.get('peer')!=str(args.peer)) or
              (args.status and row.get('status')!=args.status) or
              (args.detail and row.get('detail')!=args.detail) or
              (args.reason and row.get('reason')!=args.reason)):
            continue
        else:
            total+=1
        if not args.summary:
            print(json.dumps(row,ensure_ascii=True),flush=True)
            continue
        for field,count in counts.items():
            if field not in row:
                continue
            key=str(row[field])
            if key not in count and len(count)>=16384:
                capped=True
                key='[additional values]'
            count[key]+=1
    if args.summary:
        print(json.dumps(dict(events=total,queue_drops_unfiltered=lost,distinct_values_capped=capped,
                              top={k:v.most_common(20) for k,v in counts.items()}),indent=2))

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--since',default='30 minutes ago')
    cli.add_argument('--peer',type=ipaddress.ip_address)
    cli.add_argument('--reason')
    cli.add_argument('--detail')
    cli.add_argument('--status',type=int)
    cli.add_argument('--stdin',action='store_true')
    group=cli.add_mutually_exclusive_group()
    group.add_argument('--summary',action='store_true')
    group.add_argument('--follow',action='store_true')
    args=cli.parse_args()
    if args.stdin:
        render(sys.stdin,args)
        return
    command=['/usr/bin/journalctl','_SYSTEMD_UNIT=aegis-team.service','--output=cat','--no-pager','--since='+args.since]
    if args.follow:
        command.extend(['--follow','--no-tail'])
    with subprocess.Popen(command,stdout=subprocess.PIPE,text=True,errors='replace') as proc:
        try:
            render(proc.stdout,args)
        except (BrokenPipeError,KeyboardInterrupt):
            proc.terminate()
            return
        raise SystemExit(proc.wait())

if __name__=='__main__':
    main()
