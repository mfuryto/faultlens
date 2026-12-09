"""Compare bounded explanations using existing, boot-local investigation evidence."""

from collections import defaultdict, deque

from .evidence_links import journal_rows,resolve

MAX_CASES=12
OOM_WINDOW_US=60_000_000
FAILURES={'systemd.start_job_failed','systemd.service_failed'}
RULES=FAILURES|{'kernel.oom','kernel.hung_task'}


def retained_findings(child):
    seen=set()
    for query,_,findings in journal_rows(child,()):
        for index,finding in enumerate(findings):
            if finding['rule_id'] not in RULES:
                continue
            ref=finding['evidence'][0]
            identity=(finding['rule_id'],ref['boot_id'],ref.get('cursor_sha256'))
            if identity[-1] and identity in seen:
                continue
            if identity[-1]:
                seen.add(identity)
            yield {'query':query,'index':index,'reference':ref,'rule_id':finding['rule_id']},finding


def hypothesis(title,comparison,assessment,reason,*,supports=(),weakens=(),missing=(),evidence=(),step):
    return {'title':title,'comparison':comparison,'assessment':assessment,'reason':reason,
            'supports':list(supports),'weakens':list(weakens),'missing':list(missing),
            'evidence':list(evidence),'next_step':step}


def link(location, association=None):
    return {'finding':location,'association':association}


def service_hypotheses(location,finding,oom,child):
    recovery=finding.get('service_recovery',{})
    network=finding.get('network_service_association',{})
    unit=recovery.get('unit') or network.get('unit')
    invocation=recovery.get('failure_invocation_id') or network.get('invocation_id')
    stamp=location['reference']['monotonic_us']
    boot=location['reference']['boot_id']
    near=[(ref,item) for ref,item in oom if ref['reference']['boot_id']==boot
          and 0<=stamp-ref['reference']['monotonic_us']<=OOM_WINDOW_US
          and unit and item['oom_association']['unit']==unit]
    matched=[(ref,item) for ref,item in near if invocation and
             item['oom_association']['invocation_id']==invocation and ref['reference']['monotonic_us']<stamp]
    supported=[(ref,item) for ref,item in matched if item['oom_association']['invocation_status']=='supported']
    reliable=bool(supported)
    conflicts=[(ref,item) for ref,item in near if invocation and item['oom_association']['invocation_id']
               and item['oom_association']['invocation_id']!=invocation]
    relevant=((supported or matched)[:1]+conflicts[:1]) or near[:1]
    oom_result=hypothesis('OOM-related service failure','Candidate explanation',
        'Supported relationship' if reliable else 'Possible' if matched else 'Unknown',
        'A kernel victim and this service failure share a supported invocation.' if reliable else
        'The available OOM association does not establish a causal link to this failure.',
        supports=['A preceding OOM report names the same service and invocation.'] if matched else [],
        weakens=['A nearby OOM report names a different invocation of this service.'] if conflicts else [],
        missing=['Evidence that the killed process caused this service failure.']+
                ([] if reliable else ['A supported same-invocation match between the OOM victim and the failed service.']),
        evidence=[link(location)]+[link(ref,'oom_association') for ref,_ in relevant],
        step='Compare the killed process and manager failure with the same invocation and its memory limits.')
    network_state=network.get('status')
    net_result=hypothesis('Socket buffer pressure contributed to failure','Candidate explanation',
        'Supported relationship' if network_state=='supported' else 'Uncertain' if network_state=='uncertain' else 'Unknown',
        network.get('reason','No network-pressure association is available for this failure.'),
        supports=['The failed invocation reported a preceding socket buffer error.'] if network_state=='supported' else [],
        weakens=network.get('conflicts',[]),
        missing=['Evidence that the socket error prevented the failed operation.']+
                ([] if network_state=='supported' else ['A preceding socket error tied to the failed invocation.']),
        evidence=[link(location,'network_service_association')],
        step='Compare the socket operation with the application failure and historical endpoint or pressure evidence.')
    originals=resolve(child,finding,association_keys=())['References']
    dependency=any(item['Original evidence'].get('unit_metadata',{}).get('JOB_RESULT')=='dependency'
                   for ref in originals for item in ref['Retained source evidence']
                   if (item['Original evidence']['metadata'].get('pid'),
                       item['Original evidence']['metadata'].get('uid'),
                       item['Original evidence']['metadata'].get('comm'))==('1','0','systemd'))
    alternative=hypothesis('Service or dependency failed for another reason','Alternative explanation',
        'Supported relationship' if dependency else 'Open alternative',
        'The manager reported a dependency job result.' if dependency else
        'The failure report leaves application, configuration and dependency failures open.',
        supports=['The original manager record reports JOB_RESULT=dependency.'] if dependency else [],
        missing=['The first failed operation and the service or dependency responsible.'],
        evidence=[link(location)],
        step='Inspect the unit and dependency logs for the first failure in the affected invocation.')
    outcome=None
    if recovery:
        outcome={'reason':recovery['reason'],'status':recovery['status'],
                 'evidence':[link(location,'service_recovery')]}
    candidates=[oom_result,net_result,alternative]
    order={'Supported relationship':0,'Possible':1,'Uncertain':2,'Open alternative':3,'Unknown':4}
    candidates.sort(key=lambda item:order[item['assessment']])
    return unit,candidates,outcome


def other_hypotheses(location,finding):
    oom=finding.get('oom_association')
    if oom is not None:
        return (oom.get('unit'),[hypothesis('OOM affected the reported service','Affected component',
            'Supported relationship' if oom['service_status']=='supported' else 'Uncertain',
            oom['reason'],supports=['The kernel victim cgroup identifies the service.'] if oom['service_status']=='supported' else [],
            missing=['The origin of memory pressure and the consequences for the service.'],
            evidence=[link(location,'oom_association')],
            step='Inspect the victim, memory limits and pressure for the affected boot and invocation.')])
    storage=finding.get('storage_association',{})
    device=storage.get('device',{})
    state=storage.get('status')
    return (device.get('name') or device.get('block_id'),[
        hypothesis('Storage error contributed to task blocking','Candidate explanation',
            'Supported relationship' if state=='supported' else 'Possible' if state=='possible' else 'Uncertain',
            storage.get('reason','No device association was evaluated for the blocked task.'),
            supports=['A preceding error and the blocked task report identify the same block device.'] if state=='supported' else [],
            weakens=[storage['reason']] if storage.get('device_conflict') else [],
            missing=['Evidence tying the blocked operation to the error or identifying the failing storage layer.'],
            evidence=[link(location,'storage_association')],
            step='Compare the original task wait and device records with the affected mount and storage stack.'),
        hypothesis('The task was blocked for another reason','Alternative explanation','Open alternative',
            'The blocked-task report leaves other I/O, filesystem locks and unrelated waits open.',
            missing=['A task wait stack or other independent evidence of the blocked operation.'],
            evidence=[link(location)],step='Inspect the recorded task context and alternative wait paths.')])


CHANGE_STEPS = {
    'Package action': 'Compare the first failed operation in this invocation with the named package transaction and its terminal log.',
    'Firewall change': 'Inspect the original rule change and drop trace for this exact connection, then confirm the intended path from an authorized client.',
    'Systemd configuration': 'Open the manager diagnostic and inspect the exact unit setting and first failed operation.',
    'Auditd configuration': 'Open the exact file diagnostic and compare the named setting with the expected service configuration.',
    'Etckeeper configuration': 'Open the exact file diagnostic and compare the committed path and setting with the intended configuration.',
}


def failure_key(reference):
    cursor = reference.get('cursor_sha256')
    if cursor:
        return reference['boot_id'], reference['monotonic_us'], reference['realtime_us'], cursor
    return None


def change_hypotheses(report):
    indexed = defaultdict(list)
    for index, row in enumerate(report.get('system_changes', {}).get('rows', ())):
        failure = row.get('failure')
        category = row['category']
        if (not failure or row['assessment'] != 'Supported sequence' or category not in CHANGE_STEPS
                or category == 'Firewall change' and row.get('service_assessment') != 'Supported sequence'):
            continue
        key = failure_key(failure['reference'])
        if key is not None:
            candidate = hypothesis(f"{row['change']} · {row['component']}", 'Candidate explanation',
                'Supported sequence', row['reason'], supports=[row['reason']], missing=[row['missing']],
                evidence=[{'system_change': index, 'failure': failure}], step=CHANGE_STEPS[category])
        if not row['boot_id']:
            from .system_changes import detail as change_detail
            detail = change_detail(row)
            candidate['change_evidence'] = {label: detail[label] for label in
                ('Source', 'Log evidence', 'Related log evidence', 'Audit evidence', 'Git evidence') if label in detail}
        indexed[key].append(candidate)
    return indexed


def ranked_events(events):
    queues = defaultdict(list)
    for event in events:
        ref = event[1]['reference']
        queues[event[0], ref['boot_id']].append(event)
    queues = {key: deque(sorted(group, key=lambda event: -event[1]['reference']['monotonic_us']))
              for key, group in queues.items()}
    while queues:
        key = min(queues, key=lambda item: (item[0], -queues[item][0][1]['reference']['realtime_us'], item[1]))
        queue = queues[key]
        yield queue.popleft()
        if not queue:
            del queues[key]


def first_check(report):
    priority = {'Supported sequence': 0, 'Supported relationship': 1, 'Possible': 2,
                'Uncertain': 3, 'Open alternative': 4, 'Unknown': 5}
    candidates = ((case, candidate) for case in report.get('root_cause_overview', {}).get('cases', ())
                  for candidate in case['hypotheses'])
    return min(candidates, key=lambda pair: priority[pair[1]['assessment']], default=None)


def build(data):
    cases=[]
    consumed=set()
    pending=[]
    for child in data['investigations']:
        findings=list(retained_findings(child))
        oom=[(ref,item) for ref,item in findings if 'oom_association' in item]
        failures=[(ref,item) for ref,item in findings if item['rule_id'] in FAILURES]
        for ref,item in failures:
            pending.append((0,ref,item,child,oom))
        for ref,item in findings:
            if 'oom_association' in item or 'storage_association' in item:
                pending.append((1,ref,item,child,oom))

    changes = change_hypotheses(data)
    truncated=False
    for priority,ref,item,child,oom in ranked_events(pending):
        observation=ref['reference']
        identity=(observation['boot_id'],ref['query'],ref['index'])
        if identity in consumed:
            continue
        if len(cases)>=MAX_CASES:
            truncated=True
            break
        if priority==0:
            component,hypotheses,outcome=service_hypotheses(ref,item,oom,child)
            for hypothesis_row in hypotheses:
                for evidence in hypothesis_row['evidence']:
                    matched=evidence['finding']
                    if evidence['association']=='oom_association':
                        consumed.add((matched['reference']['boot_id'],matched['query'],matched['index']))
        else:
            component,hypotheses=other_hypotheses(ref,item)
            outcome=None
        hypotheses = changes.get(failure_key(observation), []) + hypotheses
        cases.append({'boot_id':observation['boot_id'],'realtime_us':observation['realtime_us'],
                      'monotonic_us':observation['monotonic_us'],'event':item['title'],
                      'component':component,'hypotheses':hypotheses,'recovery':outcome})
    source_gaps=[name+' coverage is incomplete.' for name,state in data['query_coverage'].items()
                 if state['state']!='available' or state['record_limit_reached']]
    if data['scope_limit_reached']:
        source_gaps.append('Some boot scopes were omitted by the interpretation limit.')
    for name,state in data['optional_sources'].items():
        if state in {'unavailable','partial'}:
            source_gaps.append(name+' optional evidence is incomplete.')
    if any(child.get(key) for child in data['investigations'] for key in (
            'oom_associations_truncated','storage_associations_truncated','service_recovery_truncated',
            'network_service_associations_truncated')):
        source_gaps.append('One or more source association limits were reached.')
    return {'state':'available' if cases else 'insufficient_evidence','cause':'Unknown',
            'cases':cases,'source_gaps':source_gaps,'case_limit_reached':truncated,
            'limitations':['Hypotheses concern the displayed component and boot. Separate cases do not establish a common cause.',
                           'Supported relationships describe specific evidence links. Overall root cause remains unknown.',
                           'Current readings, missing data and temporal proximity alone cannot prove past conditions or refute a hypothesis.']}


def detail(case, row):
    from .investigation import utc
    value={'Assessment':row['assessment']+'. '+row['reason'],
           'Scope':(case['component'] or 'Component unknown')+' | '+case['boot_id']+' | '+utc(case['realtime_us']),
           'Supporting evidence':row['supports'] or ['No discriminating support retained.'],
           'Weakening evidence':row['weakens'] or ['No contradictory evidence identified in the retained scope.'],
           'Missing evidence':row['missing'],'Next check':row['next_step']}
    return {**value, **row.get('change_evidence', {})}


def original_records(report, row):
    children={child['selected_boot']['boot_id']:child for child in report['investigations']}
    result=[]
    seen=set()
    records = []
    for item in row['evidence']:
        if 'system_change' in item:
            from .system_changes import original_records as change_records
            changes = report.get('system_changes', {}).get('rows', [])
            index = item['system_change']
            if 0 <= index < len(changes) and changes[index].get('failure') == item['failure']:
                records.extend(change_records(report, changes[index]))
            continue
        location=item['finding']
        child=children.get(location['reference']['boot_id'])
        if child is None:
            continue
        findings=next((findings for query,_,findings in journal_rows(child,()) if query==location['query']),[])
        index=location['index']
        if not 0<=index<len(findings):
            continue
        finding=findings[index]
        if finding['rule_id']!=location['rule_id'] or finding['evidence'][0]!=location['reference']:
            continue
        keys=(item['association'],) if item['association'] else ()
        for ref in resolve(child,finding,association_keys=keys)['References']:
            for evidence in ref['Retained source evidence']:
                records.append(evidence['Original evidence'])
    for record in records:
        origin=record.get('reference',{})
        cursor=origin.get('cursor_sha256')
        identity=(origin.get('boot_id'),cursor,origin.get('monotonic_us')) if cursor else id(record)
        if identity not in seen:
            seen.add(identity)
            result.append(record)
    return result
