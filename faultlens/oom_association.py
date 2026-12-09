"""Associate retained kernel OOM reports with journaled system-service identity."""
from collections import defaultdict
import re

from .evidence_links import Evidence,journal_rows
from .journal import UNIT_NAME, UNIT_OOM_KILL, evidence_record

WINDOW_US = 5_000_000
MAX_LINKS = 4
MAX_ASSOCIATIONS = 32
MAX_NEARBY = 32
KILLED = re.compile(r'^(?:Out of memory|Memory cgroup out of memory): Killed process ([1-9][0-9]{0,9})(?: |$)')
VICTIM = re.compile(r'^oom-kill:constraint=[A-Z_]+,[^\r\n]*?,task_memcg=(/[^,\r\n]+),task=[^,\r\n]+,pid=([1-9][0-9]{0,9}),uid=[0-9]{1,10}\n?$')
PID = re.compile(r'[1-9][0-9]{0,9}')
BUCKET_US = WINDOW_US


def victim_unit(path):
    components=path[1:].split('/')
    if (len(components)<2 or components[0]!='system.slice'
            or any(not part.endswith('.slice') or not UNIT_NAME.fullmatch(part) for part in components[:-1])):
        return None
    name=components[-1]
    return name if len(name)<=255 and name.endswith('.service') and UNIT_NAME.fullmatch(name) else None


def nearby(index, row, key, *, before=False):
    boot,stamp=row.scope
    start,end=stamp-WINDOW_US,stamp-1 if before else stamp+WINDOW_US
    matches=[]
    for bucket in range(start//BUCKET_US,end//BUCKET_US+1):
        for item,value in index.get((boot,key,bucket),()):
            if start<=item.scope[1]<=end:
                matches.append((item,value))
                if len(matches)>MAX_NEARBY:
                    return None
    return matches


def association(kill, pid, kills, victims, processes, manager):
    related=[]
    def result(service, invocation, unit, invocation_id, reason, evidence=()):
        return {'victim_pid':int(pid),'service_status':service,'invocation_status':invocation,
                'unit':unit,'invocation_id':invocation_id,'reason':reason,
                'evidence':[item.link() for item in [*related,*evidence][:MAX_LINKS]]}

    neighbors=nearby(kills,kill,pid)
    contexts=nearby(victims,kill,pid,before=True)
    reporters=nearby(processes,kill,pid,before=True)
    if neighbors is None or len(neighbors)!=1 or contexts is None or reporters is None:
        return result('uncertain','unknown',None,None,'Multiple reports for this PID or an evidence limit prevent a unique match.')
    related.extend(item for item,_ in contexts[:MAX_LINKS-2])
    names={unit for _,unit in contexts}
    if len(names)>1:
        return result('uncertain','unknown',None,None,'Kernel victim cgroup reports disagree.')
    unit=next(iter(names),None)
    sender_units={fields['_SYSTEMD_UNIT'] for _,fields in reporters}
    if unit is None:
        related.extend(item for item,_ in reporters[:MAX_LINKS])
        return result('uncertain' if reporters else 'unknown','unknown',None,None,
                      'The kernel report has no supported victim service cgroup. PID and timing alone are insufficient.')
    if sender_units - {unit}:
        return result('uncertain','unknown',None,None,'The victim cgroup and journal sender unit disagree.',
                      [item for item,_ in reporters])
    service='supported'
    sender_ids={fields['_SYSTEMD_INVOCATION_ID'] for _,fields in reporters if '_SYSTEMD_INVOCATION_ID' in fields}
    manager_rows=nearby(manager,kill,unit)
    if manager_rows is None:
        return result(service,'uncertain',unit,None,'The kernel identifies the service. Too many manager reports prevent a unique invocation match.')
    # An explicit unit OOM notification corroborates the unit. Without a victim
    # PID it cannot attribute this particular kill independently.
    manager_ids={identity for _,identity in manager_rows if identity}
    candidates=sender_ids | manager_ids
    by_invocation={}
    for item,fields in reporters:
        if fields.get('_SYSTEMD_INVOCATION_ID'):
            by_invocation.setdefault(fields['_SYSTEMD_INVOCATION_ID'],item)
    for item,identity in manager_rows:
        if identity: by_invocation.setdefault(identity,item)
    refs=list(by_invocation.values())
    if len(candidates)>1:
        return result(service,'uncertain',unit,None,'The kernel identifies the service. Nearby invocation IDs disagree.',refs)
    if sender_ids and manager_ids:
        refs.append(next(item for item,identity in manager_rows if identity))
        return result(service,'supported',unit,next(iter(candidates)),
                      'The victim cgroup identifies the service. An earlier record from the victim PID and the manager OOM report agree on the invocation ID.',refs)
    if candidates:
        return result(service,'possible',unit,next(iter(candidates)),
                      'The victim cgroup identifies the service. Only one journal source associates an invocation ID with this event.',refs)
    return result(service,'unknown',unit,None,'The victim cgroup identifies the service. No matching invocation ID was retained.')


def attach(data, entries):
    if not any(finding['rule_id']=='kernel.oom' for _,_,findings in journal_rows(data,()) for finding in findings):
        return
    main=data.get('journal_records') or [evidence_record(entry) for entry in entries]
    origins=list(journal_rows(data,main))
    indexes=[defaultdict(list) for _ in range(4)]
    kills,victims,processes,manager=indexes
    seen,events,origins_by_reference=set(),{},{}
    for source,records,findings in origins:
        for index,record in enumerate(records):
            row=Evidence(source,index,record)
            ref=row.reference
            signature=(ref['boot_id'],ref['monotonic_us'],ref['realtime_us'],ref.get('cursor_sha256'))
            key=signature if ref.get('cursor_sha256') else (source,index)
            metadata=record['metadata']
            fields=record.get('unit_metadata',{})
            message=record['message']
            kernel=metadata['transport']=='kernel' and record['analysis_text_available']
            match=KILLED.match(message) if kernel else None
            if match:
                location=(source,signature)
                origins_by_reference[location]=None if location in origins_by_reference else key
            if not match and not fields and not (kernel and message.startswith('oom-kill:')):
                continue
            if key in seen:
                continue
            seen.add(key)
            boot,stamp=row.scope
            bucket=stamp//BUCKET_US
            if kernel:
                if match:
                    pid=match[1]
                    kills[boot,pid,bucket].append((row,None))
                    events[key]=(row,pid)
                else:
                    match=VICTIM.fullmatch(message) if message.count(',task_memcg=')==1 else None
                    if match:
                        victims[boot,match[2],bucket].append((row,victim_unit(match[1])))
            pid=metadata['pid']
            unit=fields.get('_SYSTEMD_UNIT')
            if metadata['transport']!='kernel' and PID.fullmatch(pid) and unit:
                processes[boot,pid,bucket].append((row,fields))
            unit=fields.get('UNIT')
            if (metadata['pid']=='1' and metadata['uid']=='0' and metadata['comm']=='systemd'
                    and metadata['message_id']==UNIT_OOM_KILL and unit and unit.endswith('.service')):
                manager[boot,unit,bucket].append((row,fields.get('INVOCATION_ID')))
    outcomes={}
    for source,_,findings in origins:
        for finding in findings:
            if finding['rule_id']!='kernel.oom':
                continue
            ref=finding['evidence'][0]
            signature=(ref['boot_id'],ref['monotonic_us'],ref['realtime_us'],ref.get('cursor_sha256'))
            key=origins_by_reference.get((source,signature))
            if key in events:
                if key not in outcomes:
                    if len(outcomes)>=MAX_ASSOCIATIONS:
                        data['oom_associations_truncated']=True
                        continue
                    outcomes[key]=association(*events[key],*indexes)
                finding['oom_association']=outcomes[key]
            else:
                finding['oom_association']={'victim_pid':None,'service_status':'unknown',
                    'invocation_status':'unknown','unit':None,'invocation_id':None,'evidence':[],
                    'reason':'The original kernel record did not provide a uniquely usable victim PID.'}
