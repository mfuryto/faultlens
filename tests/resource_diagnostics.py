"""Bounded synthetic resource metadata; never print worker traceback or source data."""
import json
import math
import re
import subprocess

MODES={'status','health','check','history','diagnose','diagnose-atop','check-history','diagnose-pstore',
       'diagnose-pstore-archive','diagnose-stalls','diagnose-clock','diagnose-system','diagnose-events',
       'diagnose-review','diagnose-overlay','diagnose-journal-loss','incidents','diagnose-integrated',
       'diagnose-extended','network','security','diagnose-ssh','diagnose-firewall','network-sockets',
       'phase3-security','ssh-statistics','tui-ssh','firewall-state','tui-firewall','ports','tui-ports',
       'tui-status','tui-diagnostic','tui-health'}


def number(value):
    return str(round(value,4)) if type(value) in {int,float} and 0<=value<1e9 and math.isfinite(value) else 'unknown'


def failure_lines(result):
    """Return only known scenario names and bounded numeric measurements."""
    if not result.returncode:return []
    try:data=json.loads(result.stdout)
    except (ValueError,TypeError):
        match=re.search(r"--worker[\s'\",]+([a-z0-9-]+)",result.stderr or '')
        mode=match[1] if match and match[1] in MODES else 'unknown'
        return ['Resource worker failed: '+mode]
    if not isinstance(data,dict):return []
    commands,profiles=data.get('commands',{}),data.get('profiles',[])
    if not isinstance(commands,dict) or not isinstance(profiles,list):return []
    rows=[(mode,item) for mode,item in commands.items() if isinstance(item,dict) and not item.get('within_regression_budget')]
    rows += [(item.get('mode'),item) for item in profiles if isinstance(item,dict) and not item.get('passed')]
    lines=[]
    for mode,item in rows[:32]:
        if not isinstance(mode,str) or mode not in MODES:continue
        lines.append('Resource check: '+mode+' cpu='+number(item.get('cpu_max_seconds',item.get('cpu_seconds')))+
              ' wall='+number(item.get('startup_wall_max_seconds',item.get('wall_seconds')))+
              ' rss='+number(item.get('peak_rss_max_mib',item.get('peak_rss_mib')))+
              ' memory='+number(item.get('address_space_limit_mib',item.get('memory_mib'))))
    return lines


def emit(result):
    for line in failure_lines(result):
        print(line)


def capture(argv,**options):
    try:return subprocess.run(argv,**options)
    except subprocess.TimeoutExpired:
        kind='benchmark' if str(argv[2]).endswith('/benchmark.py') else 'profiles'
        print('Resource suite timed out: '+kind+' after='+number(options.get('timeout')))
        raise
