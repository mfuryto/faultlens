"""Relate retained network pressure reports to a service failure without causal claims."""
from bisect import bisect_left,bisect_right
from collections import defaultdict
import errno
import re

from .evidence_links import Evidence,journal_rows
from .journal import SERVICE_LIFECYCLE,evidence_record
from .service_recovery import FAILURES

WINDOW_US=60_000_000
MAX_ASSOCIATIONS=32
MAX_LINKS=4
SOCKET_ERROR=re.compile(r'(?:accept4?|sendto|sendmsg|recvfrom|recvmsg)(?:\(\))?'
                        r'(?: failed)?: No buffer space available\.?\n?',re.IGNORECASE)
BACKLOG=re.compile(r'(?:TCP|(?:TCP: )?request_sock_TCP(?:v6)?): Possible SYN flooding on port '
                   r'(?:[0-9]{1,5}|[0-9.]{7,15}:[0-9]{1,5}|\[[0-9a-fA-F:]+\]:[0-9]{1,5})'
                   r'\. (?:Sending cookies|Dropping request)\.\n?')
PRESSURE_SERIES={'receive_errors','receive_drops','udp_input_errors','tcp_retransmitted_segments'}


def preceding(index,key,stamp,*,include_after=False):
    times,rows=index.get(key,([],[]))
    left=bisect_left(times,stamp-WINDOW_US)
    right=bisect_right(times,stamp+WINDOW_US) if include_after else bisect_left(times,stamp)
    return rows[left:right]


def recording_pressure(data):
    recording=data.get('atop',{})
    captures={sample['sample_index']:sample for sample in recording.get('samples',[])}
    result=[]
    for finding in data.get('security_analysis',{}).get('findings',[]):
        if finding['rule_id']!='security.historical_traffic_anomaly':
            continue
        ref=finding['evidence'][0]
        if ref['series'][-1] not in PRESSURE_SERIES:
            continue
        sample=captures.get(ref['sample_index'])
        if sample and not sample['since_boot']:
            end=sample['timestamp_s']*1000000
            result.append((end-sample['interval_s']*1000000,end,
                           {'source':'atop','sample_index':ref['sample_index'],
                            'output_sha256':ref['output_sha256'],'series':ref['series']}))
    return result


def attach(data, entries):
    origins=list(journal_rows(data,data.get('journal_records') or [evidence_record(row) for row in entries]))
    failures,applications,backlog={},defaultdict(list),defaultdict(list)
    seen=set()
    for source,records,_ in origins:
        for index,record in enumerate(records):
            meta=record['metadata']
            fields=record.get('unit_metadata',{})
            manager=(meta['pid'],meta['uid'],meta['comm'])==('1','0','systemd')
            unit=fields.get('UNIT' if manager else '_SYSTEMD_UNIT','')
            failure=manager and unit.endswith('.service') and SERVICE_LIFECYCLE.get(meta['message_id'])=='failed'
            socket=(not manager and meta['transport'] in {'journal','stdout','syslog'} and
                    unit.endswith('.service') and meta.get('reported_errno')==errno.ENOBUFS and
                    record['analysis_text_available'] and SOCKET_ERROR.fullmatch(record['message']))
            queue=(meta['transport']=='kernel' and record['analysis_text_available'] and
                   BACKLOG.fullmatch(record['message']))
            if not (failure or socket or queue):
                continue
            row=Evidence(source,index,record)
            ref=row.reference
            signature=(*row.scope,ref['realtime_us'],ref.get('cursor_sha256'))
            key=signature if ref.get('cursor_sha256') else (source,index)
            if failure:
                location=(source,signature)
                failures[location]=None if location in failures else (row,unit,fields.get('INVOCATION_ID'),key)
            elif key not in seen:
                seen.add(key)
                if socket:
                    applications[row.scope[0],unit].append((row,fields.get('_SYSTEMD_INVOCATION_ID')))
                else:
                    backlog[row.scope[0]].append((row,None))
    for group in (applications,backlog):
        for key,rows in group.items():
            rows.sort(key=lambda item:item[0].scope[1])
            group[key]=([row.scope[1] for row,_ in rows],rows)
    samples=recording_pressure(data)
    outcomes={}
    for source,_,findings in origins:
        for finding in findings:
            if finding['rule_id'] not in FAILURES:
                continue
            ref=finding['evidence'][0]
            signature=(ref['boot_id'],ref['monotonic_us'],ref['realtime_us'],ref.get('cursor_sha256'))
            failure=failures.get((source,signature))
            if failure is None:
                continue
            row,unit,invocation,key=failure
            if key not in outcomes:
                if len(outcomes)>=MAX_ASSOCIATIONS:
                    data['network_service_associations_truncated']=True
                    continue
                boot,stamp=row.scope
                near=preceding(applications,(boot,unit),stamp,include_after=True)
                kernel=preceding(backlog,boot,stamp)
                matching=[item for item,identity in near
                          if invocation and identity==invocation and item.scope[1]<stamp]
                context=[ref for start,end,ref in samples if start<row.reference['realtime_us']<=end][:MAX_LINKS]
                if matching:
                    status='supported'
                    reason='The same service invocation reported a socket buffer error before systemd reported the failure. The error does not establish why the service failed.'
                    evidence=matching
                elif near:
                    status='uncertain'
                    reason='The service reported a socket buffer error, but its invocation or order does not match this failure.'
                    evidence=[item for item,_ in near]
                elif kernel or context:
                    status='uncertain'
                    reason='Kernel queue reports or recorded network pressure overlap this investigation. They do not identify the affected service invocation.'
                    evidence=[item for item,_ in kernel]
                else:
                    status='unknown'
                    reason='No matching historical pressure evidence was retained. Current network readings cannot establish conditions at the time of the failure.'
                    evidence=[]
                conflicts=[]
                if not matching and near:
                    if invocation and any(identity and identity!=invocation for _,identity in near):
                        conflicts.append('A nearby socket report belongs to a different invocation.')
                    if invocation and any(identity==invocation and item.scope[1]>stamp for item,identity in near):
                        conflicts.append('A socket report from this invocation was recorded after the failure.')
                outcomes[key]={'conflicts':conflicts,'unit':unit,'invocation_id':invocation,'status':status,'reason':reason,
                               'evidence':[item.link() for item in evidence[-MAX_LINKS:]],'atop_evidence':context}
            finding['network_service_association']=outcomes[key]
