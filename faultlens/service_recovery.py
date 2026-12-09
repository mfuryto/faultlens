"""Bounded boot-local sequences of reported systemd service lifecycle events."""
from bisect import bisect_left, bisect_right
from collections import defaultdict

from .evidence_links import Evidence,journal_rows
from .journal import SERVICE_LIFECYCLE,evidence_record

WINDOW_US = 300_000_000
MAX_ASSOCIATIONS = 32
FAILURES = {'systemd.start_job_failed','systemd.service_failed'}


def sequence(anchor, events):
    row,_,failed_id=anchor
    timestamps,timeline=events
    stamp=row.scope[1]
    tied=bisect_right(timestamps,stamp)-bisect_left(timestamps,stamp)>1
    later=timeline[bisect_right(timestamps,stamp):bisect_right(timestamps,stamp+WINDOW_US)]
    restart=starting=started=after=None
    ambiguous_start=False
    for event in later:
        evidence,kind,identity=event
        same_time=bisect_right(timestamps,evidence.scope[1])-bisect_left(timestamps,evidence.scope[1])>1
        if kind=='failed' or started and kind in {'stopped','restart','starting'}:
            after=event
            tied |= same_time
            break
        if kind=='restart':
            restart=event
            starting=None
            tied |= same_time
        elif kind=='starting' and not started:
            starting=event
            tied |= same_time
        elif kind=='started' and not started:
            fields=evidence.record.get('unit_metadata',{})
            invalid=evidence.record.get('rejected_unit_metadata',[])
            ambiguous_start=('JOB_RESULT' in invalid or fields.get('JOB_RESULT','done')!='done'
                             or (identity is not None and identity==failed_id)
                             or starting is not None and starting[2] and identity and starting[2]!=identity)
            started=event
            tied |= same_time

    if tied:
        status='uncertain'
        reason='Lifecycle reports share a monotonic timestamp. Their order cannot be established.'
    elif started and ambiguous_start:
        status='uncertain'
        reason='A later start report exists, but its job result or invocation does not support a distinct successful attempt.'
    elif after:
        status='uncertain'
        reason=('A start was reported, followed by another failure, stop or start/restart report.'
                if started else 'Another failure was reported before a successful start was observed.')
    elif started:
        status='start_observed'
        reason='Systemd reported a later successful start job. Sustained recovery and application availability remain unverified.'
    else:
        status='unknown'
        reason='No successful start was retained within five minutes in this boot. Recovery remains unknown.'
    restart_status=('scheduled' if restart else 'not_observed')
    return {'unit':row.record['unit_metadata']['UNIT'],'status':status,'restart_status':restart_status,
            'failure_invocation_id':failed_id,'start_invocation_id':started[2] if started else None,
            'start_attempt_observed':starting is not None,
            'reason':reason,'evidence':[item[0].link() for item in (restart,starting,started,after) if item]}


def attach(data, entries):
    origins=list(journal_rows(data,data.get('journal_records') or [evidence_record(item) for item in entries]))
    groups=defaultdict(list)
    locations={}
    observed={}
    for source,records,_ in origins:
        for index,record in enumerate(records):
            meta=record['metadata']
            if (meta['pid'],meta['uid'],meta['comm'])!=('1','0','systemd'):
                continue
            kind=SERVICE_LIFECYCLE.get(meta['message_id'])
            fields=record.get('unit_metadata',{})
            unit=fields.get('UNIT','')
            if not kind or not unit.endswith('.service'):
                continue
            row=Evidence(source,index,record)
            ref=row.reference
            signature=(*row.scope,ref['realtime_us'],ref.get('cursor_sha256'))
            key=signature if ref.get('cursor_sha256') else (source,index)
            if kind=='failed':
                location=(source,signature)
                locations[location]=None if location in locations else key
            if key not in observed:
                observed[key]=(row,kind,fields.get('INVOCATION_ID'))
                groups[row.scope[0],unit].append(observed[key])
    for group,events in groups.items():
        events.sort(key=lambda event:event[0].scope[1])
        groups[group]=([event[0].scope[1] for event in events],events)

    outcomes={}
    for source,_,findings in origins:
        for finding in findings:
            if finding['rule_id'] not in FAILURES:
                continue
            ref=finding['evidence'][0]
            signature=(ref['boot_id'],ref['monotonic_us'],ref['realtime_us'],ref.get('cursor_sha256'))
            key=locations.get((source,signature))
            if key is None:
                continue
            if key not in outcomes:
                if len(outcomes)>=MAX_ASSOCIATIONS:
                    data['service_recovery_truncated']=True
                    continue
                anchor=observed[key]
                unit=anchor[0].record['unit_metadata']['UNIT']
                outcomes[key]=sequence(anchor,groups[ref['boot_id'],unit])
            finding['service_recovery']=outcomes[key]
