"""Problem/time-centered investigations with bounded, boot-isolated evidence."""
import json
import math
import time
from collections import defaultdict

from .commands import Command, CommandRunner, Result
from .incidents import diagnose, history
from .journal import (BOOT_ID,MAX_BYTES,MAX_RECORDS,bounded_structure,entries,
                      reject_constant,unique_object,validate_window)
from .models import report

MODES=('now','period','before-restart')
MAX_SCOPES=7
RECENT_US=15*60*1000000
LIMITS=[
    'Current measurements describe collection time only; they do not establish conditions during an earlier incident.',
    'Journal receipt-time bounds apply to every requested query. Missing or unmatched records never prove absence of faults.',
    'Each query retains at most 500 records across all boots; at most seven boot partitions are interpreted. Coverage is not complete.',
    'Monotonic chronology is boot-local. Different boots are never combined into a causal timeline.',
    'Source authenticity and the underlying cause remain unverified. No elevation, configuration change or external report exposure occurs.',
]


def partition(result,since_us,until_us,boot_id=None):
    """Validate the entire captured response before exposing any boot partition."""
    from .backup_evidence import sanitize
    meta={'command_state':result.state,'returncode':result.returncode,'state':'unavailable',
          'parse_state':'not_attempted','records_retained':0,'record_limit_reached':False}
    if result.state!='completed' or result.returncode!=0: return {},meta
    try:
        if len(result.stdout.encode('utf-8'))>MAX_BYTES: raise ValueError('Journal byte limit')
        lines=[line for line in result.stdout.splitlines() if line.strip()]
        if len(lines)>MAX_RECORDS+1: raise ValueError('Journal record limit')
        groups=defaultdict(list)
        for line in lines:
            item=json.loads(line,object_pairs_hook=unique_object,parse_constant=reject_constant)
            bounded_structure(item)
            identity=item.get('_BOOT_ID') if isinstance(item,dict) else None
            if not isinstance(identity,str) or not BOOT_ID.fullmatch(identity) or (boot_id is not None and identity!=boot_id):
                raise ValueError('Invalid boot scope')
            if sanitize(item):
                line = json.dumps(item, ensure_ascii=False, separators=(',', ':'))
            groups[identity].append(line)
        for identity,rows in groups.items():
            entries('\n'.join(rows),identity,validator=lambda entry:
                (since_us is None or entry.realtime_us>=since_us) and (until_us is None or entry.realtime_us<=until_us))
        # Drop a single global sentinel, not one per boot. Validate it before dropping.
        if len(lines)>MAX_RECORDS:
            first=lines[0];identity=json.loads(first)['_BOOT_ID'];groups[identity].pop(0)
        groups={identity:'\n'.join(rows) for identity,rows in groups.items() if rows}
        meta.update(state='available',parse_state='valid' if lines else 'empty',
                    records_retained=min(len(lines),MAX_RECORDS),record_limit_reached=len(lines)>MAX_RECORDS)
        return groups,meta
    except (ValueError,TypeError,UnicodeError,RecursionError):
        meta['parse_state']='invalid';return {},meta


def ranked_boots(captured):
    ranks = {}
    for groups in captured.values():
        for identity, raw in groups.items():
            for line in raw.splitlines():
                item = json.loads(line)
                priority = item.get('PRIORITY', '')
                severity = 0 if priority in ('0', '1', '2', '3') else 1 if priority == '4' else 2
                rank = severity, -int(item['__REALTIME_TIMESTAMP']), identity
                if identity not in ranks or rank < ranks[identity]:
                    ranks[identity] = rank
    return sorted(ranks, key=ranks.__getitem__)


class PartitionRunner:
    """Serve captured journal records and forward explicitly selected Atop replay."""
    def __init__(self,identity,queries,coverage,recording_runner):
        self.identity,self.queries,self.coverage=identity,queries,coverage
        self.recording_runner=recording_runner

    def read_atop(self,date,start,end):
        return self.recording_runner.read_atop(date,start,end)

    def read_atop_extended(self,date,start,end):
        return self.recording_runner.read_atop_extended(date,start,end)

    def run(self,command):
        if command not in {Command.JOURNAL_BOOTS,Command.JOURNAL_SYSTEM_BOOTS}: raise ValueError('Unexpected partition command')
        return Result('completed','0 '+self.identity+' retained-scope\n',0)
    def response(self,query):
        meta=self.coverage[query]
        if meta['state']!='available': return Result('unavailable')
        return Result('completed',self.queries[query].get(self.identity,''),0)
    def read_boot(self,identity): return self.response('tail')
    def read_system_boot(self,identity): return self.response('tail')
    def read_boot_window(self,identity,since_us,*,until_us=None,system=False): return self.response('tail')
    def read_boot_until(self,identity,until_us,*,system=False): return self.response('tail')
    def read_event_candidates(self,identity,query,**options): return self.response(query)
    def read_ssh_candidates(self,identity,**options): return self.response('ssh_events')
    def read_firewall_candidates(self,identity,**options): return self.response('firewall_events')


def collect(runner=None,*,sources=None,mode='now',boot_id=None,boot_index=None,since_us=None,until_us=None,
            system_journal=False,search_events=True,search_ssh=False,search_firewall=False,
            sample_seconds=.1,sockets=False,network_context=False,atop_date=None,atop_extended=False,sysstat_history=False,
            pstore=False,pstore_archive=False,pstore_collector=None,pstore_archive_collector=None,clock=time.time,
            resolver_target=None):
    if resolver_target is not None:
        from .resolver_context import selector
        selector(resolver_target)
    if type(sample_seconds) not in {int,float} or not math.isfinite(sample_seconds) or not .05<=sample_seconds<=1: raise ValueError('Invalid sample duration')
    if mode not in MODES: raise ValueError('Unknown investigation mode')
    validate_window(since_us,until_us)
    if boot_id is not None and (not isinstance(boot_id,str) or not BOOT_ID.fullmatch(boot_id)): raise ValueError('Invalid boot filter')
    if boot_index is not None and (type(boot_index) is not int or not -128<=boot_index<=0): raise ValueError('Invalid boot index')
    if mode=='before-restart' and boot_index==0: raise ValueError('Before-restart mode requires a previous boot')
    if boot_id is not None and boot_index is not None: raise ValueError('Conflicting boot filters')
    if any(type(v) is not bool for v in (system_journal,search_events,search_ssh,search_firewall,sockets,
                                         network_context,atop_extended,sysstat_history,pstore,pstore_archive)):
        raise ValueError('Invalid investigation option')
    if atop_extended and not atop_date: raise ValueError('Recording date required')
    if network_context and mode!='now':raise ValueError('Current network context requires now mode')
    if mode=='period' and (since_us is None or until_us is None): raise ValueError('A selected period requires both time boundaries')
    if mode!='period' and (since_us is not None or until_us is not None): raise ValueError('Explicit boundaries require period mode')
    if mode=='now':
        until_us=int(clock()*1000000);since_us=max(0,until_us-RECENT_US);validate_window(since_us,until_us)
    if atop_date:
        from .recordings import recording_date
        recording_date(atop_date)
    runner=runner or CommandRunner()
    data=report('investigate',[])
    data.update(mode=mode,root_cause='Unknown',state='unavailable',current={},investigations=[],query_coverage={},
                journal_scope={'requested':'system' if system_journal else 'visible','completeness':'unknown'},
                requested_window={'since_realtime_us':since_us,'until_realtime_us':until_us},
                boot_filter={'requested':boot_id if boot_id is not None else boot_index,'resolved':boot_id,'resolved_index':None},
                scope_limit_reached=False,omitted_boot_scopes=0,uninterpreted_records={},selection_state='not_required')
    data['limitations']=list(LIMITS)
    data['current_snapshot_state']='requested' if mode=='now' else 'not_requested_for_historical_mode'
    if mode=='now':
        from .health import collect as health
        from .network import collect as network
        data['current']['health']=health(sources,runner,sample_seconds=sample_seconds)
        if network_context:
            from .network_sampling import practical
            data['current']['network']=practical(sources,runner,sample_seconds=sample_seconds,sockets=sockets)
        else:data['current']['network']=network(sources,sample_seconds=sample_seconds)
        if sockets and not network_context:
            from .sockets import attach
            attach(data['current']['network'],runner)
    if boot_index is not None or (mode=='before-restart' and boot_id is None):
        listing=history(runner,system_journal=system_journal)
        requested=boot_index if boot_index is not None else -1
        selected=next((boot for boot in listing['boots'] if boot['index']==requested),None)
        data['selection_state']='resolved' if selected else 'unavailable'
        data['boot_listing']=listing['boot_listing']
        if selected:
            boot_id=selected['boot_id'];data['boot_filter'].update(resolved=boot_id,resolved_index=selected['index'])
        else:
            data['limitations'].append('The requested previous boot/filter could not be resolved; no wider fallback query was run.')
    from .docker_network_archive import load as load_docker_archive
    from .docker_recording_status import collect as docker_recording_status

    archived = load_docker_archive()
    captured = {}
    if data['selection_state']!='unavailable':
        queries=['tail']+(['kernel_warnings','systemd_events','resolver_events','raid_events','backup_events'] if search_events else [])
        if search_ssh: queries.append('ssh_events')
        if search_firewall: queries.append('firewall_events')
        for query in queries:
            result=runner.read_journal_window(since_us,until_us,boot_id=boot_id,
                query=None if query=='tail' else query,system=system_journal)
            captured[query],data['query_coverage'][query]=partition(result,since_us,until_us,boot_id)
        # Rank retained evidence without imposing a cross-boot causal chronology.
        ordered=ranked_boots(captured)
        data['scope_limit_reached']=len(ordered)>MAX_SCOPES
        data['omitted_boot_scopes']=max(0,len(ordered)-MAX_SCOPES)
        omitted=set(ordered[MAX_SCOPES:])
        data['uninterpreted_records']={query:{identity:text for identity,text in values.items() if identity in omitted}
            for query,values in captured.items() if any(identity in omitted for identity in values)}
        for identity in ordered[:MAX_SCOPES]:
            child=diagnose(PartitionRunner(identity,captured,data['query_coverage'],runner),boot_id=identity,
                atop_date=atop_date if len(ordered)==1 else None,atop_extended=atop_extended and len(ordered)==1,
                system_journal=system_journal,search_events=search_events,search_ssh=search_ssh,
                incident_aligned_atop=True,search_firewall=search_firewall,since_us=since_us,until_us=until_us,show_evidence=True)
            # The cache uses index 0 only to reuse the single-boot parser. No actual
            # relative index was discovered by a period query, so never expose it.
            index=data['boot_filter']['resolved_index'] if identity==data['boot_filter']['resolved'] else None
            child['selected_boot']['index']=index
            for boot in child['boots']: boot['index']=index
            child['global_query_coverage']=data['query_coverage']
            child['limitations'].append(('Relative boot index is unknown for this retained time-window partition.' if index is None else
                'Relative boot index comes from the selected listing snapshot.')+' Global query caps also apply.')
            child['inquiry_context']={'mode':mode,'requested_window':dict(data['requested_window']),
                'requested_boot_filter':data['boot_filter']['requested'],'resolved_boot_filter':boot_id,
                'journal_scope':data['journal_scope']['requested'],'source_role':'journal_partition'}
            data['investigations'].append(child)
        for child in data['investigations']:
            journal_sources=[(row['query'],row) for row in child.get('event_search',{}).get('queries',[])]
            journal_sources += [(query,child[key]) for query,key in (('ssh_events','ssh_analysis'),('firewall_events','firewall_analysis')) if key in child]
            for query,source in journal_sources:
                if source['state']!='available' and data['query_coverage'][query]['state']=='available':
                    data['query_coverage'][query].update(state='partial',parse_state='source_validation_incomplete')
        states=[row['state']=='available' for row in data['query_coverage'].values()]
        data['state']='available' if all(states) and not data['scope_limit_reached'] else 'partial' if any(row['state'] in {'available','partial'} for row in data['query_coverage'].values()) else 'unavailable'
        from .dns_investigation import build as dns_investigation
        from .docker_dns import attach as attach_docker_dns, eligible as docker_dns_case
        data['dns_investigation'] = dns = dns_investigation(data, captured.get('resolver_events', {}), runner)
        if any(docker_dns_case(case) for case in dns['cases']):
            groups, coverage = {}, {'state': 'not_requested'}
            lifecycle_reader = None
            if search_events:
                result = runner.read_journal_window(since_us, until_us, boot_id=boot_id,
                                                    query='docker_dns_events', system=system_journal)
                groups, coverage = partition(result, since_us, until_us, boot_id)

                def lifecycle_reader():
                    events = runner.read_journal_window(since_us, until_us, boot_id=boot_id,
                                                        query='docker_lifecycle_journal', system=system_journal)
                    return partition(events, since_us, until_us, boot_id)

            attach_docker_dns(dns, data['investigations'], groups, coverage, runner=runner, sources=sources,
                              archived=archived, lifecycle_reader=lifecycle_reader)
    now_us = until_us if mode == 'now' else int(clock()*1_000_000)
    data['docker_network_recording'] = docker_recording_status(runner, data, *archived, now_us=now_us)
    if resolver_target is not None:
        from .resolver_context import collect as resolver_context
        data['resolver_context'] = resolver_context(resolver_target, sources=sources, runner=runner)
    if atop_date and len(data['investigations'])!=1:
        data['atop']={'state':'unavailable','reason':'select_one_retained_boot_for_optional_recording_correlation',
                      'samples':[],'correlations':[]}
    if sysstat_history:
        from .sysstat_history import WINDOW_SECONDS, collect as replay_sysstat

        start, end = since_us, until_us
        if mode == 'before-restart' and len(data['investigations']) == 1:
            records = data['investigations'][0]['journal_records']
            if records:
                end = max(row['reference']['realtime_us'] for row in records)
                start = max(0, end - WINDOW_SECONDS * 1000000)
        data['sysstat'] = replay_sysstat(runner, start, end)
        if mode == 'before-restart' and end is not None:
            data['sysstat']['window_basis'] = 'The last retained journal receipt for the selected boot anchors this replay.'
    for requested,key,collector in ((pstore,'pstore',pstore_collector),(pstore_archive,'pstore_archive',pstore_archive_collector)):
        if requested:
            if key=='pstore':
                from .pstore import analyze
            else:
                from .pstore_archive import analyze
            data[key]=analyze(collector)
    data['optional_sources']={key:(data[key]['state'] if key in data else
        data['investigations'][0].get('atop',{}).get('state','unavailable') if key=='atop' and atop_date and len(data['investigations'])==1 else 'not_requested')
        for key in ('atop','pstore','pstore_archive')}
    if sysstat_history:
        data['optional_sources']['sysstat'] = data['sysstat']['state']
    for source in data['current'].values():
        source['inquiry_context']={'mode':mode,'requested_window':dict(data['requested_window']),
            'requested_boot_filter':data['boot_filter']['requested'],'resolved_boot_filter':boot_id,
            'journal_scope':data['journal_scope']['requested'],'source_role':'current_snapshot'}
    from .service_baselines import build as service_baseline
    from .service_resources import build as service_resources
    from .invocation_resources import build as invocation_resources
    for child in data['investigations']:
        if baseline := service_baseline(child, since_us):
            child['service_baseline'] = baseline
        if resources := service_resources(child):
            child['service_resources'] = resources
            if restarts := invocation_resources(child, runner):
                resources['invocation_resources'] = restarts
    from .raid_history import build as raid_history
    storage_inputs = {}
    data['raid_history'] = raid_history(data, captured.get('raid_events', {}), runner, now_us=now_us,
                                        storage_inputs=storage_inputs)
    from .system_changes import build as system_changes
    data['system_changes']=system_changes(data,sources,runner)
    from .storage_incidents import build as storage_incidents
    data['storage_incidents'] = storage_incidents(data, storage_inputs)
    from .backup_evidence import build as backup_evidence
    data['backup_evidence'] = backup_evidence(data, captured.get('backup_events', {}))
    from .root_cause import build
    data['root_cause_overview']=build(data)
    return data


def story(data):
    from .investigation import examples,utc
    faults=[(finding,child) for child in data['investigations'] for finding,count,source in examples(child)
            if finding['severity'] in {'warning','critical'}]
    reviews=[];current_gaps=[]
    if data['current']:
        from .current_views import build
        current_rows=[row for child in data['current'].values() for row in build(child)['rows']]
        reviews=[row for row in current_rows if row.assessment in {'Review','Critical'}]
        current_gaps=[row for row in current_rows if row.assessment=='Gap']
    gaps=[name+': '+('global 500-record cap reached; earlier records may be omitted' if row['record_limit_reached'] else row['state']+' ('+row['parse_state']+')') for name,row in data['query_coverage'].items()
          if row['state']!='available' or row['record_limit_reached']]
    if data['selection_state']=='unavailable':gaps.append('Requested previous boot/filter could not be resolved; no fallback was queried.')
    if data['scope_limit_reached']:gaps.append(str(data['omitted_boot_scopes'])+' additional boot scopes were omitted by the interpretation cap.')
    for child in data['investigations']:
        if child.get('unsupported_messages'):gaps.append('Some retained messages could not be interpreted.')
        for source in [child.get(key,{}) for key in ('ssh_analysis','firewall_analysis')]+child.get('event_search',{}).get('queries',[]):
            if source and (source.get('state') not in {'available','not_requested'} or source.get('unsupported_messages_in_response')):
                gaps.append('Some requested journal searches or message bodies could not be assessed.')
        if child.get('state')!='available':gaps.append('A boot partition has no usable main journal tail; independent source results remain available.')
    dns_cases = data.get('dns_investigation', {}).get('cases', [])
    if faults:answer='Recorded problems to investigate: '+'; '.join(dict.fromkeys(finding['title'] for finding,child in faults)) +'.'
    elif any(row['event'] == 'member_disabled' for row in data.get('raid_history', {}).get('events', [])):
        answer='Linux RAID reported a disabled member. Open RAID history for the affected array and nearby disk evidence.'
    elif data.get('storage_incidents', {}).get('events'):
        event = data['storage_incidents']['events'][0]
        answer = f"{event['event']} reported on {event['device']}. Open Storage incidents to check the timing."
    elif any(row['event'].endswith('_interrupted') for row in data.get('raid_history', {}).get('events', [])):
        answer = 'An interrupted RAID consistency operation was reported. Review RAID history for a later completion.'
    elif data.get('backup_evidence', {}).get('last_failure'):
        answer = 'A backup or transfer error was reported. Review Backup evidence for retries and later outcomes.'
    elif dns_cases:answer='Recorded DNS or name-resolution failures need review. Wider resolver impact is unverified.'
    elif data['state']=='unavailable':answer='The requested journal evidence could not be assessed. No fault or absence of faults can be established.'
    elif gaps:answer='Available records were checked, but the requested evidence has coverage gaps. What happened remains unverified.'
    else:answer='No supported fault pattern matched the readable records in this scope. This is not an all-clear.'
    if not faults and data['state']=='available' and not any(row['records_retained'] for row in data['query_coverage'].values()):
        answer='The journal queries completed but returned no records in this scope. No fault or absence of faults can be established.'
    from .investigation import unclassified_records
    if any(unclassified_records(child) for child in data['investigations']):answer+=' Unclassified warning/event records need manual review.'
    assessment=answer
    if data['mode']=='now':
        assessment='Current readings: '+str(len(reviews))+' items to review. '+assessment
    if data['mode']=='now':answer='Current measurements: '+str(len(reviews))+' review items; '+str(len(current_gaps))+' coverage gaps. '+answer
    if faults and (gaps or data['state']!='available'):answer+=' Some requested evidence could not be assessed.'
    crash_matches=sum(bool(row.get('panic_signature_lines')) for key in ('pstore','pstore_archive') for row in data.get(key,{}).get('records',[]))
    if crash_matches:
        crash_note=' Independent crash fragments contain possible panic signatures. Event time, boot association and cause are unverified.'
        assessment+=crash_note
        answer+=crash_note
    for key,state in data.get('optional_sources',{}).items():
        if state not in {'available','not_requested'}:gaps.append(key+': '+state+'; optional evidence is incomplete.')
    start,end=(data['requested_window'][key] for key in ('since_realtime_us','until_realtime_us'))
    label={'now':'Problems now','period':'Selected period','before-restart':'Before restart'}[data['mode']]
    scope=label+'; '+('UTC '+utc(start)+' to '+utc(end) if start is not None else 'retained boot-filter evidence; restart boundary unverified')
    scope+='; boot filter '+str(data['boot_filter']['resolved'] or 'none')+'; journal '+data['journal_scope']['requested']+'.'
    from .root_cause import first_check
    chosen = first_check(data)
    next_step = ('Open a current reading or recorded report for its meaning, original evidence and next investigation.'
                 if chosen is None else chosen[1]['next_step'])
    if chosen is None and data.get('storage_incidents', {}).get('events'):
        next_step = data['storage_incidents']['events'][0].get('assessment', {}).get(
            'first_check', 'Compare the retained ext4 count with dated errors in Storage.')
    elif chosen is None and data.get('backup_evidence', {}).get('last_failure'):
        from .backup_evidence import detail as backup_detail
        next_step = backup_detail(data['backup_evidence'])['First check']
    elif chosen is None and dns_cases:
        next_step = dns_cases[0]['first_check']
    return {'answer':answer,'assessment':assessment,'scope':scope,'next':next_step,
            'cause':'Underlying cause: Unknown. Current readings are not evidence of past conditions.',
            'ending':'Last retained records do not prove a crash, freeze or complete shutdown. Boot-local timelines remain separate.',
            'gaps':gaps,'shutdown':'Unknown'}


def save_summary(data, destination):
    """Write a short operator summary with explicit scope, without original records."""
    import os
    from .cli import safe_text
    from .root_cause import first_check

    view = story(data)
    lines = ['FaultLens investigation summary', '', view['scope'], view['answer'], view['cause'],
             '', 'Next check: ' + view['next']]
    if chosen := first_check(data):
        case, candidate = chosen
        lines.extend(['Component: ' + (case['component'] or 'Unknown'),
                      'Evidence assessment: ' + candidate['assessment']])
    if view['gaps']:
        lines.extend(['', 'Coverage gaps', *dict.fromkeys(view['gaps'])])

    def private_create(path, flags):
        return os.open(path, flags, 0o600)

    with open(destination, 'x', encoding='utf-8', opener=private_create) as out:
        out.write('\n'.join(safe_text(line) for line in lines) + '\n')


def render(data,out):
    from .presentation import line,render as render_source
    view=story(data)
    print('Faultlens - Investigate (read-only)',file=out)
    for key in ('answer','scope','cause'):line(out,view[key])
    line(out, 'Next check: '+view['next'])
    if data.get('backup_evidence', {}).get('events'):
        from .backup_evidence import detail as backup_detail
        print('\nBackup evidence', file=out)
        for label, values in backup_detail(data['backup_evidence']).items():
            for value in values if isinstance(values, list) else [values]:
                line(out, label + ' | ' + value)
    if data.get('storage_incidents', {}).get('events'):
        from .storage_incidents import detail as incident_detail
        print('\nStorage incidents', file=out)
        for label, values in incident_detail(data['storage_incidents']).items():
            for value in values if isinstance(values, list) else [values]:
                line(out, label + ' | ' + value)
    if raid := data.get('raid_history'):
        from .investigation import utc
        from .raid_history import coverage_detail, coverage_lines, event_cells
        from .raid_health_trend import detail as trend_detail

        print('\nRAID history', file=out)
        if not raid['events']:
            line(out, 'No supported RAID event was retained. Historical RAID health is unknown.')
        for row in raid['events']:
            when, device, event, assessment = event_cells(row)
            line(out, f'{when} | {device} | {event} | Disk link {assessment}')
            if trend := row.get('pre_failure_health'):
                for label, value in trend_detail(trend).items():
                    for item in value if isinstance(value, list) else [value]:
                        line(out, f'{label} | {item}', '  ')
            line(out, row['disk_link']['reason'], '  ')
            if assessment := row.get('storage_assessment'):
                from .storage_incidents import explanation
                for value in explanation(assessment):
                    line(out, value, '  ')
            for gap in coverage_lines(row):
                line(out, 'Data coverage | ' + gap, '  ')
            if identity := row.get('historical_identity'):
                identifiers = ' / '.join(identity['identifiers'][key] for key in ('wwn', 'serial')
                                         if key in identity['identifiers'])
                line(out, 'Historical disk identity | ' + (identifiers or identity['status']), '  ')
            if saved := row.get('archived_identity'):
                line(out, f"Saved disk identity link | {saved['status']} | {saved['reason']}", '  ')
                observations = ([saved['event_observation']] if saved['event_observation'] else [])
                for item in observations + saved['related_observations']:
                    line(out, f"{utc(item['realtime_us'])} | {item['array']} / {item['member']} | boot {item['boot_id']}", '    ')
            if historical := row.get('historical_health'):
                line(out, f"Historical SMART/NVMe | {historical['status']} | {historical['reason']}", '  ')
                if excluded := historical.get('identity_excluded_count'):
                    line(out, f'Reports excluded by disk identity | {excluded}', '  ')
                for item in historical['reports']:
                    line(out, utc(item['reference']['realtime_us']) + ' | ' + item['message'], '    ')
        if current := raid.get('current_device_health'):
            line(out, 'Current device health | Not checked. ' + current['scope'])
        line(out, 'Data coverage', '  ')
        for label, value in coverage_detail(raid).items():
            for item in value if isinstance(value, list) else [value]:
                line(out, f'{label} | {item}', '    ')
    if recording := data.get('docker_network_recording'):
        from .docker_recording_status import detail as recording_detail

        print('\nDocker IP recording', file=out)
        for label, value in recording_detail(recording).items():
            for item in value if isinstance(value, list) else [value]:
                line(out, f'{label} | {item}')
    if dns := data.get('dns_investigation'):
        from .dns_investigation import historical_resolver_detail

        print('\nDNS and local resolver', file=out)
        if not dns['cases']:
            line(out, 'No supported DNS failure retained. Resolver and lookup health are unknown.')
        for case in dns['cases']:
            line(out, f"{case['unit']} | {case['symptom']} | {case['assessment']}")
            if replica := case['evidence'][0].get('replica'):
                line(out, 'Reporting container: '+replica.get('identifier', 'Unknown')+'. '+replica['reason'], '  ')
            for label, value in historical_resolver_detail(case.get('historical_resolver')).items():
                line(out, f'{label} | {value}', '  ')
            line(out, case['reason'], '  ')
            line(out, case['uncertainty'], '  ')
            line(out, 'First check: '+case['first_check'], '  ')
        line(out, dns['scope'])
        if dns['partial']:
            line(out, 'DNS evidence coverage is incomplete. See source coverage and retained evidence.')
    if resolver := data.get('resolver_context'):
        from .resolver_context import detail as resolver_detail
        print('\nCurrent resolver configuration', file=out)
        for label, value in resolver_detail(resolver).items():
            for item in value if isinstance(value, list) else [value]:
                line(out, f'{label} | {item}')
    from .root_cause import detail
    overview=data.get('root_cause_overview',{})
    if overview:
        print('\nRoot cause overview',file=out)
        if not overview['cases']:
            line(out,'Insufficient retained evidence to compare explanations.')
        for case in overview['cases']:
            line(out,(case['component'] or 'Component unknown')+' | '+case['event'])
            for hypothesis in case['hypotheses']:
                line(out,hypothesis['title']+' | '+hypothesis['comparison'],'  ')
                for title,content in detail(case,hypothesis).items():
                    line(out,title+' | '+(' '.join(content) if isinstance(content,list) else content),'    ')
            if case['recovery']:
                line(out,'Service recovery | '+case['recovery']['reason'],'  ')
        if overview['case_limit_reached']:
            line(out,'The overview was capped. Additional findings remain in the source views.')
        for gap in overview['source_gaps']:
            line(out,'Coverage gap | '+gap)
    from .recording_presentation import (application_detail, baseline_detail, baseline_labels, baseline_values,
                                         investigation_baselines, invocation_window, recovery_detail)
    for child in data['investigations']:
        for title, baseline in investigation_baselines(child):
            observed, confidence = baseline_labels(baseline)
            print('\n' + title, file=out)
            line(out, observed + ' | ' + confidence)
            for row in baseline.get('deviations', []):
                line(out, f"{row['label']} | {baseline_values(row)} | {row['confidence']}", '  ')
            line(out, 'First check: ' + baseline['next_check'])
            line(out, baseline['reason'])
            info = baseline_detail(baseline)
            for item in (*info.get('Earlier dates', ()), *info.get('Service coverage', ())):
                line(out, item, '  ')
            if baseline.get('limit'):
                line(out, baseline['limit'])
            if restarts := baseline.get('invocation_resources'):
                print('\nBefore and after restart', file=out)
                line(out, restarts['reason'])
                for case in restarts['restart_cases']:
                    line(out, case['unit'] + ' | ' + case['reason'])
                    info = baseline_detail(case)
                    for label in ('Restart report (UTC)', 'Before invocation', 'After invocation'):
                        line(out, label + ' | ' + info[label], '  ')
                    if assessment := case.get('recovery_assessment'):
                        info = recovery_detail(assessment)
                        line(out, 'Recovery after restart | ' + assessment['outcome'], '  ')
                        for label in ('Resource assessment', 'Service journal', 'Journal follow-up through (UTC)',
                                      'Last usable resource measurement (UTC)', 'Limits'):
                            line(out, label + ' | ' + info[label], '    ')
                        if check := assessment.get('application'):
                            app_info = application_detail(check)
                            line(out, 'Application response | ' + check['label'] + ' | ' + check['reason'], '    ')
                            for response in app_info.get('Observed HTTP responses (UTC)', ()):
                                line(out, response, '      ')
                        for trend in assessment['resource_trends']:
                            line(out, trend['measure'] + ' | ' + trend['status'] + ' | ' + trend['reason'], '    ')
                        line(out, 'Recovery check: ' + assessment['next_check'], '    ')
                    for row in case['deviations']:
                        line(out, f"{row['label']} | after vs before | {baseline_values(row)} | {row['confidence']}", '  ')
                    if case['state'] == 'no_deviations':
                        line(out, 'No clear resource deviation across the comparable intervals.', '  ')
                    for reading in case['invocation_intervals']:
                        if reading['status'] == 'Uncertain':
                            line(out, 'Uncertain | ' + invocation_window(reading) + ' | ' + reading['reason'], '  ')
                    line(out, 'First check: ' + case['next_check'], '  ')
    changes=data.get('system_changes')
    if changes:
        from .system_changes import detail as change_detail
        print('\nSystem changes',file=out)
        if not changes['rows']:
            line(out,'No system changes retained by the evaluated sources.')
        for change in changes['rows']:
            line(out,change['component']+' | '+change['change']+' | '+change['assessment'])
            for label,value in change_detail(change).items():
                line(out,label+' | '+(' / '.join(value) if isinstance(value,list) else value),'  ')
        for path,state in {**changes['journal_coverage'], **changes['package_coverage'],
                           **changes.get('configuration_coverage',{}), **changes.get('container_coverage',{}), **changes.get('kernel_coverage',{}), **changes.get('firewall_coverage',{})}.items():
            line(out,path+' | '+state)
        if changes['row_limit_reached']:
            line(out,'System change display limit reached.')
        for limit in changes['limits']:
            line(out,limit)
    for source in data['current'].values():render_source(source,out)
    for child in data['investigations']:
        line(out,'Retained boot identity: '+child['selected_boot']['boot_id'])
        render_source(child,out)
    for gap in view['gaps']:line(out,'Coverage gap: '+gap)
    if source := data.get('sysstat'):
        from .sysstat_history import detail as sysstat_detail, sample_detail as sysstat_sample_detail

        print('\nSysstat history', file=out)
        line(out, source['state'].capitalize())
        for label, value in sysstat_detail(source).items():
            for item in value if isinstance(value, list) else (value,):
                line(out, label + ' | ' + item, '  ')
        if source['samples']:
            line(out, 'Latest retained interval')
            for label, value in sysstat_sample_detail(source['samples'][-1]).items():
                for item in value if isinstance(value, list) else (value,):
                    line(out, f'{label} | {item}', '  ')
    for key in ('pstore','pstore_archive','atop'):
        if key in data:line(out,key+': '+data[key]['state']+'; independent source, boot association unverified. Use --json for retained fields.')
    line(out,'Next: '+view['next'])
    for limit in data['limitations']:line(out,'Limit: '+limit)
