"""Relate retained kernel storage reports and blocked tasks without inferring cause."""
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict

from .evidence_links import Evidence,journal_rows
from .incidents import HUNG_TASK
from .journal import evidence_record

WINDOW_SECONDS = 120
MAX_TASKS = 32
MAX_LINKS = 4
DEVICE_NAME = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}'
BLOCK_ERROR = re.compile(r'^(?:(?:blk_update_request: )?I/O error, dev |Buffer I/O error on dev )'
                         rf'({DEVICE_NAME})(?=[, \n]|$)')
EXT4_ERROR = re.compile(rf'^EXT4-fs error \(device ({DEVICE_NAME})\):')
JBD2 = re.compile(rf'jbd2/({DEVICE_NAME})-[0-9]+')
STORAGE_RULES = {'kernel.io_error','kernel.filesystem_error'}


def correlate(task, match, errors):
    boot,stamp=task.scope
    times,rows=errors.get(boot,([],[]))
    window=min(int(match['seconds']),WINDOW_SECONDS)*1000000
    left=bisect_left(times,stamp-window)
    right=bisect_right(times,stamp)
    thread=JBD2.fullmatch(match['task'])
    target={'name':thread[1] if thread else None,
            'block_id':task.record['metadata'].get('kernel_device')}
    matches=[]
    conflicts=[]
    for error,reported in rows[left:right]:
        same_id=bool(target['block_id'] and target['block_id']==reported['block_id'])
        same_name=bool(thread and target['name']==reported['name'])
        conflict=((same_name and target['block_id'] and reported['block_id'] and not same_id)
                  or (same_id and target['name'] and reported['name'] and not same_name))
        if conflict: conflicts.append(error)
        if (same_id or same_name) and not conflict:
            matches.append((same_id and error.scope[1]<stamp,error,reported))
    matches.sort(key=lambda match:(not match[0],-match[1].scope[1]))
    status='unknown'
    reason='No supported storage error was retained in the preceding journal window.'
    affected=dict(target)
    if conflicts:
        status='uncertain'
        reason='The reported device name and block-device ID disagree. No storage error was attributed to this task.'
    elif matches:
        if matches[0][0]:
            status='supported'
            reason='A preceding storage error and the blocked-task report identify the same block device in this boot.'
            affected['name']=target['name'] or matches[0][2]['name']
        else:
            status='possible'
            if target['block_id'] and target['block_id']==matches[0][2]['block_id']:
                reason='Both reports identify the same block device, but their monotonic timestamps tie. Their order is unresolved.'
            else:
                reason='The JBD2 journal-thread name matches the reported error device. The name alone does not verify block-device identity.'
    elif left<right:
        status='uncertain'
        reason='Nearby storage errors have no matching device evidence for this task. Time proximity alone does not establish a link.'
    links=[item.link() for item in conflicts[:MAX_LINKS]] if conflicts else [item.link() for _,item,_ in matches[:MAX_LINKS]]
    return {'status':status,'device':affected,'kernel_reported_io_wait':bool(match['io_wait']),
            'reason':reason,'evidence':links,'device_conflict':bool(conflicts)}


def attach(data, entries):
    main=data.get('journal_records') or [evidence_record(entry) for entry in entries]
    origins=list(journal_rows(data,main))
    indexed,errors={},defaultdict(list)
    seen=set()
    for source,records,_ in origins:
        for index,record in enumerate(records):
            if record['metadata']['transport']!='kernel' or not record['analysis_text_available']:
                continue
            row=Evidence(source,index,record)
            ref=row.reference
            key=(ref['boot_id'],ref['monotonic_us'],ref['realtime_us'],ref.get('cursor_sha256'))
            message=record['message']
            storage=BLOCK_ERROR.match(message) or EXT4_ERROR.match(message)
            hung=HUNG_TASK.fullmatch(message) if not storage else None
            if not hung and not storage:
                continue
            target={'name':storage[1] if storage else None,
                    'block_id':record['metadata'].get('kernel_device')}
            indexed[source,key]=None if (source,key) in indexed else (row,hung,target)
            if storage:
                identity=key if ref.get('cursor_sha256') else (source,index)
                if identity not in seen:
                    seen.add(identity)
                    errors[row.scope[0]].append((row,target))
    for boot,rows in errors.items():
        rows.sort(key=lambda pair:pair[0].scope[1])
        errors[boot]=([row.scope[1] for row,_ in rows],rows)
    outcomes={}
    for source,_,findings in origins:
        for finding in findings:
            rule=finding['rule_id']
            if rule not in STORAGE_RULES and rule!='kernel.hung_task':
                continue
            ref=finding['evidence'][0]
            key=(ref['boot_id'],ref['monotonic_us'],ref['realtime_us'],ref.get('cursor_sha256'))
            original=indexed.get((source,key))
            if original is None:
                continue
            row,hung,target=original
            if rule in STORAGE_RULES:
                finding['storage_device']=target
            elif hung:
                identity=key if ref.get('cursor_sha256') else (source,row.index)
                if identity not in outcomes:
                    if len(outcomes)>=MAX_TASKS:
                        data['storage_associations_truncated']=True
                        continue
                    outcomes[identity]=correlate(row,hung,errors)
                finding['storage_association']=outcomes[identity]
