"""Domain tables for the UserDock-style workspace; originals are retained by reference."""
from dataclasses import dataclass

from .presentation import (reading,name,observation_view,finding_view,guide,finding_groups,
                           boot_summary_view,boot_summary_label,timeline_label,escaped)
from .tui_model import SETTING_KEYS,SETTING_NAMES
from .interface_presentation import interface_view,measurements
from .socket_presentation import row_view as socket_view,row_label as socket_label
from .recording_presentation import recording_view,sample_view,sample_label
from .crash_presentation import source_view,record_view,record_label

# Display order is independent of the existing collection and navigation IDs.
STORAGE = 8
TABS = {0: 'System', 1: 'Health', 2: 'Network', STORAGE: 'Storage', 3: 'Signals',
        4: 'History', 5: 'Investigate', 6: 'Evidence', 7: 'Settings'}
TAB_ORDER = tuple(TABS)


def snapshot_page(page):
    return {STORAGE: 0, 3: 5}.get(page, page)


@dataclass(frozen=True)
class Entry:
    cells: tuple
    original: object
    detail: dict | None = None
    kind: str = 'detail'
    context: dict | None = None
    navigation: dict | None = None


def finding_entry(item,source):
    return Entry((item['title'],item['confidence'],source,item['observation']),item,None,'finding')


def source_entries(data):
    result=[]
    for key,title in (('ssh_analysis','SSH reports'),('firewall_analysis','Firewall reports'),
                      ('network_review','Network investigation'),('event_search','Broader event search'),('atop','Recorded resources'),
                      ('pstore','Live crash evidence'),('pstore_archive','Archived crash evidence')):
        if key not in data: continue
        source=data[key]
        result.append(Entry((title,source['state'],key,'Open retained source results'),source,None,'network_issues' if key=='network_review' else key))
    return result


def collection_entry(page,state='not_collected'):
    messages={
        'not_collected':('Not collected','No snapshot has been collected for this section.'),
        'loading':('Loading','A bounded read is running. No replacement evidence is available yet.'),
        'cancelled':('Cancelled','Collection was cancelled; no replacement evidence was retained.'),
        'failed':('Unavailable','Collection did not produce a usable report. This does not establish absent events or denied access.'),
    }
    label,meaning=messages.get(state,messages['not_collected'])
    step=('Wait for collection, or use Esc to cancel.' if state=='loading' else
          'Press r to retry using existing access.' if state in {'failed','cancelled'} else
          'Open this source section to load data, or press r to request a read.')
    if page==6:
        label,meaning='No source snapshot','No source report is retained for the evidence browser.'
        step='Open a source section first; Evidence never starts its own collection.'
    detail={'Observed':meaning,'What it means':'No security or health conclusion follows from an absent snapshot.',
            'What you can do':[step]}
    return Entry(('Collection status',label,TABS[page]),None,detail)


def security_entries(data,settings):
    from .investigation_flow import signals
    return signals(data,settings)


def disk_inventory_entries(source):
    state = {'available': 'Listed', 'partial': 'Partial', 'unavailable': 'Gap'}[source['state']]
    count = len(source['rows'])
    supported = sum(bool(row['binding']) for row in source['rows'])
    reading = (f'{count} visible | {supported} eligible for SMART or NVMe' if count else
               'None visible' if state == 'Listed' else 'Could not be assessed')
    entries = [Entry(('Disks', state, reading), source,
                     {'What it means': 'Open a disk for identity, mounted filesystems and an optional health check.',
                      'Coverage': source['coverage'].get('issues', []) or [reading],
                      'Evidence limits': source['limitations']}, 'disks')]
    if supported:
        entries.append(Entry(('Check all disks', 'Run check', f'{supported} of {count} listed | SMART and NVMe'),
                             source, {'What it means': 'Enter reads supported disks one at a time. Esc stops the check.'},
                             'check_disks'))
    entries.append(Entry(('Disk history', 'Compare', 'SMART and NVMe trends, recording status and gaps'),
                         source, {'What it means': 'Compare disk checks with saved measurements.'},
                         'disk_history'))
    return entries


def disk_rows(source, checks):
    from .system_resource_views import disk_view

    rows = []
    for disk in source['rows']:
        cells, detail = disk_view(disk, source, checks.get(disk['device']))
        rows.append(Entry(cells, disk, detail, 'disk'))
    return rows


def storage_table(data):
    from .system_resource_views import raid_detail, raid_mismatch, raid_operation, raid_order, storage_decisions

    columns = ('Storage', 'Assessment', 'Current reading')
    source = data.get('filesystems')
    disk_entries = disk_inventory_entries(data['disks']) if 'disks' in data else []
    if source is None:
        gap = Entry(('Filesystems and RAID', 'Gap', 'No filesystem data in this snapshot'), None,
                    {'What it means': 'Press r to request a fresh System and Storage snapshot.'})
        return columns, [gap, *disk_entries]
    highlights, inventories = [], []
    raid = source.get('raid')
    if raid is not None:
        for array in raid_order(raid):
            if not raid_mismatch(array) and array['assessment'] == 'active' and array['array_state'] != 'broken' and array['action'] in (None, 'idle'):
                continue
            detail = raid_detail(array, raid)
            value = detail['Remaining redundancy']
            if array['action'] not in (None, 'idle'):
                value = raid_operation(array) + ' | ' + value
            condition = detail['Condition']
            if raid_mismatch(array):
                value = f"Mismatch count {array['consistency']['mismatch_sectors']} sectors | " + value
                if condition == 'Active':
                    condition = 'Review'
            highlights.append(Entry((detail['Array'], condition, value), array, detail, 'raid_array'))
    for row in storage_decisions(source):
        if row.kind == 'filesystem':
            highlights.append(Entry((row.label, row.assessment, row.value), row.original, row.detail, row.kind))
        else:
            state = {'available': 'Listed', 'partial': 'Partial', 'unavailable': 'Gap'}[row.original['state']]
            if row.assessment == 'Gap':
                state = 'Gap'
            inventories.append(Entry((row.label, state, row.value), row.original, row.detail, row.kind))
    if raid is None:
        inventories.append(Entry(('Linux RAID arrays', 'Gap', 'No RAID inventory in this snapshot'), None,
                                 {'What it means': 'RAID visibility is unknown. Press r to refresh.'}))
    if not raid or not raid['arrays']:
        inventories.sort(key=lambda row: row.kind != 'filesystems')
    inventories[1:1] = disk_entries
    return columns, highlights + inventories


def storage_coverage(entries):
    inventories = [row for row in entries if row.kind not in {'raid_array', 'filesystem', 'check_disks', 'disk_history'}]
    issues = [row.cells[0] for row in inventories if row.cells[1] in {'Gap', 'Partial'}]
    notes = []
    arrays = [row for row in entries if row.kind == 'raid_array']
    if any(row.original['array_state'] == 'broken' or row.original['assessment'] in {'degraded', 'inactive'}
           for row in arrays):
        notes.append('RAID needs review')
    elif any(row.original['assessment'] == 'unknown' for row in arrays):
        notes.append('RAID state uncertain')
    elif any(row.original.get('consistency', {}).get('state') == 'mismatch' for row in arrays):
        notes.append('RAID consistency needs review')
    elif arrays:
        notes.append('RAID operation reported')
    from .system_resource_views import capacity_assessment
    mounts = [row.original for row in entries if row.kind == 'filesystem']
    if any((row.get('ext4') or {}).get('errors_count') for row in mounts):
        notes.append('Retained ext4 errors')
    if any(capacity_assessment(row) in {'Critical', 'Review'} for row in mounts):
        notes.append('High space or inode use')
    if issues:
        notes.append('Incomplete coverage for ' + ', '.join(issues))
    summary = '  |  '.join(notes) or 'Open an inventory to inspect current readings.'
    return {'Summary': summary, 'Inventory': [' | '.join(row.cells) for row in inventories],
            'Scope': 'System and Storage share one snapshot. Press r to refresh both.',
            'Evidence limits': ['Capacity and array state alone cannot establish disk health or a past failure.',
                                'Open an inventory and press s for its coverage and limits.']}


def page_table(page,data,settings,*,retained=False):
    """Return domain columns/rows, never a primary JSON field browser."""
    if page==7:
        from .investigation_flow import PURPOSES
        return ('Collection option','Value','Purpose / access'),[
            Entry((SETTING_NAMES[key],('On' if getattr(settings,key) else 'Off') if type(getattr(settings,key)) is bool
                   else setting_value(settings,key),PURPOSES[key]),key,{'What it means':PURPOSES[key]},'setting') for key in SETTING_KEYS]
    if page==5 and (data is not None and data.get('command')=='investigate' or data is None and settings.investigation_mode):
        return ('Question / evidence','Assessment / coverage','Observation / scope','Next step'),workflow_entries(data,settings)
    if page==3:return ('Signal / evidence','State','Retained scope','Next step'),security_entries(data,settings)
    if data is None: return ('Item','Value','Status'),[collection_entry(page)]
    if page == STORAGE:
        return storage_table(data)
    if page in {0,1,2}:
        from .current_views import build
        view=build(data,('status','health','network')[page])
        rows=[Entry((row.label,row.value,row.assessment,row.meaning),row.original,row.detail,row.kind)
              for row in view['rows'] if page != 0 or retained or row.kind not in {'filesystems', 'raid_arrays'}
              or row.assessment in {'Review', 'Gap', 'Partial'}]
        if page==2:rows.append(Entry(('Port accessibility','Inspect bindings and policy','External access unverified','Open ports, owners, filtering and forwarding evidence'),None,None,'port_accessibility'))
        if page==2:rows.append(Entry(('Investigate network logs','Current or selected period','Open inquiry','Review authentication, firewall and service evidence with explicit scope'),None,None,'network_logs'))
        if settings.investigation_mode: rows.append(Entry(('Investigate a problem now','Current + recent evidence','Open inquiry','Enter opens Problems now'),'now',None,'investigation_start'))
        return ('Check','Result','Assessment','Meaning / next step'),rows
    if page==4:
        from .investigation_flow import history_entries
        return ('Reported event / source','Retained UTC','Boot / end UTC','Recorded message / state','Next step'),history_entries(data)
    if page==5:
        entries=[]
        for representative,members,source in finding_groups(data,include_members=True):
            entries.append(Entry((representative['title'],representative['confidence'],source,
                                  str(len(members))+' matched reports; not distinct incidents'),members,None,'finding_group'))
        entries=investigation_entries(data)+entries
        entries.append(Entry(('Selected boot chronology','Evidence '+data.get('state','unknown'),'Main retained tail',
            str(data.get('records_examined',0))+' records; not a complete boot'),data,None,'timeline'))
        entries.extend(source_entries(data))
        return ('Finding / evidence','Time / confidence','Recorded message / source','Next step'),entries
    from .investigation_flow import evidence
    return ('Evidence / finding','Time / state','Observed evidence','Next step'),evidence(None,data)


def related_raid_entry(array, report):
    from .investigation_flow import context
    from .raid_navigation import LIMIT, related_history

    source = related_history(array, report['raid_history'])
    return Entry(('Investigate RAID history',), source,
                 {'Investigation scope': context(report), 'Relationship limits': LIMIT},
                 'raid_history', context=report)


def raid_event_entry(row, match=None):
    from .raid_history import detail, event_cells

    *cells, assessment = event_cells(row)
    view = detail(row)
    if match:
        assessment = match['state']
        view.update({'Link to selected Storage array': match['state'], 'Relationship evidence': match['reason']})
    if row.get('coverage_gaps'):
        assessment += ' | Coverage gap'
    return Entry((*cells, assessment), row, view, 'raid_history_event',
                 navigation={'reference': row['raid_report']['reference']})


def current_raid_entry(candidate, source):
    from .system_resource_views import raid_detail

    array = candidate['array']
    association = candidate['relationship']
    detail = {'Current storage sampled at': source['time'] or 'Not verified',
              'Relationship to historical event': association['state'],
              'Relationship evidence': association['reason'],
              **raid_detail(array, source['raid'])}
    return Entry(('Current RAID array | ' + array['name'], detail['Condition'], association['state']),
                 array, detail, 'raid_array')


def source_table(entry,data):
    if entry.kind == 'sysstat':
        from .recording_presentation import utc_time
        from .sysstat_history import detail, sample_detail

        source = entry.original
        rows = [Entry(('Coverage and limits', '—', source['reason']), source, detail(source))]
        rows.extend(Entry((utc_time(row['timestamp_s']), str(row['interval_s']) + ' s',
                           ', '.join(row['measurements'])), row, sample_detail(row))
                    for row in source['samples'])
        return 'Sysstat history', ('Interval end (UTC)', 'Duration', 'Recorded measurements'), rows
    if entry.kind == 'omitted_boots':
        by_boot = {}
        for query, partitions in entry.original.items():
            for boot, retained in partitions.items():
                by_boot.setdefault(boot, {})[query] = retained
        return 'Boots outside the interpretation limit', ('Boot ID', 'Retained sources', 'Next step'), [
            Entry((boot, ', '.join(sources), 'Open boot and original evidence'), sources,
                  {'Boot ID': boot, 'Retained sources': list(sources)}, 'omitted_boot', context=data,
                  navigation={'boot_id': boot})
            for boot, sources in sorted(by_boot.items())]
    if entry.kind=='firewall_simulation':
        from .firewall_simulation import table
        return table(entry.original)
    if entry.kind=='port_services':
        return 'Sequential reported service associations',('Reported unit','Association','Next step'),[
            Entry((unit,'Current PID/cgroup; observation-time membership unverified','Open service status/logs'),{'unit':unit},kind='service') for unit in entry.original['rows']]
    if entry.kind in {'ports_report','ports_listeners','ports_translations','ports_policy','ports_addresses','ports_routes','ports_sources','ports_rule_order'}:
        from .port_presentation import table
        return table(entry.kind,entry.original,entry.navigation)
    if entry.kind in {'firewall_report','firewall_rules','firewall_chains','firewall_sets','firewall_jails','firewall_bans','firewall_sources','firewall_firewalld','firewall_firewalld_policies','firewall_firewalld_rich'}:
        from .firewall_presentation import table
        return table(entry.kind,entry.original,entry.navigation)
    if entry.kind in {'ssh_report','ssh_users','ssh_peers','ssh_timeline'}:
        from .ssh_presentation import table
        return table(entry.kind,entry.original)
    if entry.kind=='system_changes':
        from .system_changes import detail
        changes=entry.original
        rows=[Entry((row['component'],row['change'],row.get('completion',''),row['assessment']),row,detail(row),
                    'system_change_record' if row['boot_id'] or row.get('failure') or row.get('journal_references') else '')
              for row in changes['rows']]
        coverage=[path+' | '+state for path,state in {**changes['journal_coverage'], **changes['package_coverage'],
                                                        **changes.get('configuration_coverage',{}), **changes.get('container_coverage',{}), **changes.get('kernel_coverage',{}), **changes.get('firewall_coverage',{})}.items()]
        if changes['row_limit_reached']:
            coverage.append('System change display limit reached.')
        rows.append(Entry(('Coverage','Review limits','','Open'),changes,{'Evidence limits':coverage+changes['limits']}))
        return 'System changes',('Component','Change','Reported result','Incident relationship'),rows
    if entry.kind == 'investigation_details':
        from .tui_model import Settings
        return ('All investigation evidence', ('Evidence', 'Assessment', 'Observation', 'Next step'),
                workflow_entries(entry.original, Settings(), actions=False, expanded=True))
    if entry.kind=='root_cause_overview':
        from .root_cause import detail
        overview=entry.original
        rows=[]
        for case in overview['cases']:
            component=case['component'] or 'Unknown component'
            rows.extend(Entry((component,candidate['title'],candidate['assessment']),
                             candidate,detail(case,candidate),'root_cause_hypothesis', navigation={'case': case})
                        for candidate in case['hypotheses'])
            outcome=case['recovery']
            if outcome:
                label='Start reported' if outcome['status']=='start_observed' else 'Recovery uncertain'
                rows.append(Entry((component,'Service recovery outcome',label),outcome,
                                  {'What it means':outcome['reason']},'root_cause_hypothesis'))
        gaps=overview['source_gaps']+overview['limitations']
        if overview['case_limit_reached']: gaps=gaps+['The overview was capped. Additional findings remain in source views.']
        if not rows: gaps=['Insufficient retained evidence to compare explanations.']+gaps
        rows.append(Entry(('Coverage','Review limits','Open'),overview,{'Evidence limits':gaps}))
        return 'Root cause overview',('Component','Explanation','Assessment'),rows
    source=entry.original
    if entry.kind=='retained_report':
        from .tui_model import Settings
        if source['command']=='investigate':return 'Retained inquiry — original snapshot',('Question / evidence','Assessment / coverage','Observation / scope','Next step'),workflow_entries(source,Settings(),actions=False)
        page={'status':0,'health':1,'check':1,'network':2,'security':2,'incidents':4,'history':4,'diagnose':5}[source['command']]
        columns,rows=page_table(page,source,Settings(),retained=True)
        return 'Retained report — original snapshot',columns,rows
    if entry.kind=='network_issues':
        from .network_review import detail
        return 'Network observations — attack and cause remain Unknown',('Observation','Assessment','Actual evidence','Next step'),[
            Entry((row['title'],row['assessment'],row['observation'],'Enter explains / opens related evidence'),row,detail(row,source),'network_issue') for row in source['cards']]
    if entry.kind == 'raid_history':
        if 'focus_array' in source:
            return 'Investigate | RAID history for ' + source['focus_array'], (
                'Journal receipt (UTC)', 'Array / member', 'Event', 'Array link'), [
                raid_event_entry(row, match) for row, match in zip(source['events'], source['associations'])]

        return 'RAID history', ('Journal receipt (UTC)', 'Array / member', 'Event', 'Disk link'), [
            raid_event_entry(row) for row in source['events']]
    if entry.kind == 'raid_current_matches':
        return 'Current Storage | RAID candidates for ' + source['historic_name'], (
            'Current array', 'Condition', 'Relationship to historical event'), [
            current_raid_entry(candidate, source) for candidate in source['candidates']]
    if entry.kind == 'dns_investigation':
        from .dns_investigation import detail
        return 'DNS and local resolver', ('Service', 'Reported symptom', 'Assessment', 'Name'), [
            Entry((case['unit'], case['symptom'], case['assessment'], case['name'] or 'Unknown'),
                  case, detail(case), 'dns_case') for case in source['cases']]
    if entry.kind=='network_context':
        from .network_context import source_view as network_source_view
        labels={'addresses':'Addresses and link flags','routes4':'IPv4 route entries','routes6':'IPv6 route entries','owners':'Reported socket owners'}
        def owned_snapshot(row):
            return dict(row,tcp_listener_rows=sum(value['protocol']=='tcp' and value['state']=='LISTEN' for value in row['rows']),limitations=source['limitations'])
        return 'Independent local network sources',('Source','State','Retained rows','Meaning'),[
            Entry((labels[key],row['state'],str(len(row['rows'])),network_source_view(key,row)['What it means']),owned_snapshot(row) if key=='owners' else row,
                  network_source_view(key,row),'network_addresses' if key=='addresses' else 'network_routes' if key.startswith('routes') else 'sockets',
                  navigation={'network_context_source':key}) for key,row in source['sources'].items()]
    if entry.kind=='network_addresses':
        return 'Reported addresses / link flags',('Interface','Reported link state','Numeric addresses','Flags'),[
            Entry((row['ifname'],row.get('operstate','UNKNOWN'),', '.join(value['local']+'/'+str(value['prefixlen']) for value in row.get('addr_info',[])),', '.join(row.get('flags',[]))),row,
                  {'Observed':row,'What it means':'Administrative/operational flags and local address assignments only; an UP link does not verify end-to-end service connectivity.'}) for row in source['rows']]
    if entry.kind=='network_routes':
        return 'Reported route entries — policy selection unverified',('Family / table','Destination / type','Gateway / device','Scope'),[
            Entry((str(row['address_family'])+' / '+str(row.get('table','main')),str(row.get('dst','default'))+' / '+str(row.get('type','unicast')),
                   str(row.get('gateway','direct / see next hops'))+' / '+str(row.get('dev','see original')),str(row.get('scope','reported default'))),row,
                  {'Observed':row,'What it means':'A configured route entry is not a verified selected route or remote reachability. Multipath, policy rules, VRFs and other namespaces can change actual forwarding.'}) for row in source['rows']]
    if entry.kind=='network_samples':
        from .interface_presentation import measurements as measurements_for_interface
        def measurements(row):
            interface=next((item['value'] for item in row['observations'] if item['key']=='network.interfaces' and item['value'] is not None),[])
            return [item['interface']+' | '+ '; '.join(measurements_for_interface(item)[:2]) for item in interface]
        return 'Independent measured intervals — not a continuous trace',('Interval','Actual duration','Coverage','Meaning'),[
            Entry((str(row['sample_index']),str(row['sample'].get('elapsed_seconds'))+' s',row['state'],'Open byte/packet rates per interface'),row,
                {'Observed':row['started_at']+' to '+row['finished_at'],'Measurements':measurements(row),
                 'What it means':'Rates belong to each measured interval. No interface sum, sustained-rate or baseline claim is inferred. e retains every protocol counter.'}) for row in source['rows']]
    if entry.kind=='socket_owners':
        return 'Reported owners — sequential associations only',('PID / name','Descriptor','Reported service','Meaning'),[
            Entry((str(row['pid'])+' / '+row['reported_name'],str(row['fd']),row.get('service') or 'Not established','Enter opens reported service when available'),
                  dict(row,unit=row['service']) if row.get('service') else row,
                  {'What it means':'ss-reported owner, with a separate bounded procfs cgroup sample when available. Socket/PID reuse, namespaces and restricted access can prevent or mislead association.'},
                  'service' if row.get('service') else 'detail') for row in source['rows']]
    if entry.kind=='processes':
        from .system_resource_views import process_order,process_detail
        from .presentation import size
        return 'Retained current processes — CPU relative to one logical CPU',('PID','Reported name','CPU (one CPU)','Resident memory'),[
            Entry((str(row['pid']),row['name'],str(row['cpu_percent'])+'%' if row['cpu_percent'] is not None else 'Uncomparable',size(row['rss_bytes'])),
                  row,process_detail(row,source),'process') for row in process_order(source)]
    if entry.kind == 'disks':
        return 'Disks', ('Disk / size', 'SMART / NVMe', 'Health', 'RAID / mounts'), disk_rows(source, {})
    if entry.kind=='filesystems':
        from .system_resource_views import filesystem_order,filesystem_detail
        def value(row,key):
            return str(row['capacity'][key])+'%' if row['capacity'] is not None and row['capacity'][key] is not None else 'Not assessed'
        rows = [
            Entry((row['target'],row['filesystem_type']+' / '+row['state'],value(row,'user_used_percent'),value(row,'inode_used_percent')),
                  row,filesystem_detail(row,source),'filesystem') for row in filesystem_order(source)]
        return 'Filesystems', ('Mount','Type / state','Space used','Inodes used'), rows
    if entry.kind == 'raid_arrays':
        from .system_resource_views import raid_detail, raid_operation, raid_order

        rows = []
        for row in raid_order(source):
            detail = raid_detail(row, source)
            rows.append(Entry((detail['Array'], detail['Condition'], detail['Remaining redundancy'],
                               raid_operation(row)), row, detail, 'raid_array'))
        return 'Linux RAID arrays', ('Array / level', 'Condition', 'Remaining redundancy', 'Operation'), rows
    if entry.kind == 'raid_members':
        from .system_resource_views import (raid_member_association, raid_member_detail,
                                            raid_member_slot, raid_member_state)

        return 'RAID members · ' + source['name'], ('Member', 'Slot', 'Kernel state', 'Disk association'), [
            Entry((member['name'], raid_member_slot(member), raid_member_state(member), raid_member_association(member)),
                  member, raid_member_detail(member), 'raid_member') for member in source['members']]
    if entry.kind == 'raid_services':
        return 'Potentially affected services', ('Reported service', 'Evidence', 'Mounted filesystems'), [
            Entry((service['unit'], 'Observed use' if service['state'] == 'supported' else 'Uncertain link',
                   ', '.join(mount['target'] + (' (uncertain)' if mount['state'] == 'uncertain' else '')
                             for mount in service['mounts'])),
                  service, kind='service') for service in source['services']]
    if entry.kind=='service_messages':
        from .service_diagnostics import problem_rows,record_detail
        from .investigation import utc,excerpt
        rows=[]
        for item in problem_rows(data):
            index=item['record_index'];record=data['journal_records'][index]
            detail=record_detail(data,index)
            topic=2 if 'address in use' in item['title'] or 'refused connection' in item['title'] else 0
            rows.append(Entry((item['title'],utc(record['reference']['realtime_us']),
                item['invocation'],excerpt(record['message'],160)),record,detail,'service_message',
                navigation={'record_index':index,'current_page':topic}))
        return 'Service messages — explained / error / other; not independent incidents',('Message / report','Recorded UTC','Invocation scope','Actual message'),rows
    if entry.kind=='scope_details':
        from .tui_model import Settings
        columns,rows=page_table(5,source,Settings())
        return 'Retained journal evidence — source identity in originals',columns,rows
    if entry.kind=='login_sessions':
        from .sessions import detail,source_label,login_label
        return 'Reported terminal-login sessions (coverage unverified)',('Username','Terminal','Login time (UTC)','Source address / reported source'),[
            Entry((row['username'],row['terminal'],login_label(row),source_label(row)),row,detail(row)) for row in source['rows']]
    if entry.kind=='observations':
        from .current_views import observation
        values=[observation(item) for item in source]
        rank={'Critical':0,'Review':1,'Gap':2,'Measured':3,'Info':4}
        values.sort(key=lambda item:rank[item.assessment])
        return entry.cells[0],('Reading','Value','Assessment','Meaning'),[
            Entry((item.label,item.value,item.assessment,item.meaning),item.original,item.detail,'observation') for item in values]
    if entry.kind=='interfaces':
        from .current_views import interface
        values=[interface(item,data.get('sample',{})) for item in source]
        return 'All retained interfaces',('Interface','Rates','Assessment','Meaning'),[
            Entry((item.label,item.value,item.assessment,item.meaning),item.original,item.detail) for item in values]
    if entry.kind=='failed_services':
        return 'Observed failed service units',('Service unit','State','Description'),[
            Entry((item['unit'],item['active'],item['description']),item,
                {'Observed':item['unit']+' was listed as failed.',
                 'What it means':'System-manager service state only; service impact and root cause are not established.',
                 'What you can do':['Enter opens current service state, retained unit logs, message explanations and next steps. No restart or reset is performed.'],
                 'Evidence limits':source['limitations']},'service') for item in source['rows']]
    if entry.kind=='finding_group':
        return 'Matched reports (not independent incidents)',('Finding','Confidence','Source','Meaning'),[
            finding_entry(row,entry.cells[2]) for row in source]
    if entry.kind=='sockets':
        return 'Local sockets',('Protocol','State','Local endpoint','Peer endpoint'),[
            Entry((row['protocol'].upper(),row['state'],row['local']['original'],row['peer']['original']),row,socket_view(row),'socket')
            for row in source['rows']]
    if entry.kind == 'historical_baseline':
        from .investigation import excerpt, utc
        from .recording_presentation import (application_detail, baseline_detail, baseline_labels, baseline_values, invocation_values,
                                              invocation_window, recovery_detail, recovery_trend_detail, utc_time)
        baseline = entry.original
        samples = data.get('atop', {}).get('samples', ())
        index = baseline.get('sample_index')
        incident_sample = [samples[index]] if type(index) is int and 0 <= index < len(samples) else []
        rows = []
        if 'resource_trends' in baseline:
            if check := baseline.get('application'):
                navigation = {'baseline_records': check['records']}
                if not check['signals']:
                    navigation['local_http_check'] = check.get('probe_target', {})
                rows.append(Entry(('Application response', check['label'], ''), check, application_detail(check),
                                  navigation=navigation))
            for trend in baseline['resource_trends']:
                rows.append(Entry((trend['measure'], trend['status'], trend['confidence']), trend,
                                  recovery_trend_detail(trend)))
            journal = baseline['journal']
            rows.append(Entry(('Service journal', journal['label'], ''), journal, recovery_detail(baseline),
                              navigation={'baseline_records': journal['records']} if journal['records'] else None))
            return entry.cells[0], ('Measure', 'Follow-up', 'Confidence'), rows
        if 'restart_cases' in baseline:
            for case in baseline['restart_cases']:
                observed, confidence = baseline_labels(case)
                restart_time = utc(case['restart_us'])[11:19]
                summary = case['recovery_assessment']['outcome'] if 'recovery_assessment' in case else confidence + ' | ' + observed
                rows.append(Entry((case['unit'], restart_time + ' UTC', summary),
                                  case, baseline_detail(case), 'historical_baseline'))
            return entry.cells[0], ('Service', 'Restart (UTC)', 'Comparison'), rows
        if restarts := baseline.get('invocation_resources'):
            rows.append(Entry(('Before and after restart', 'Open details', restarts['reason']),
                              restarts, None, 'historical_baseline'))
        if assessment := baseline.get('recovery_assessment'):
            rows.append(Entry(('Recovery after restart', assessment['outcome'], 'Open details'),
                              assessment, recovery_detail(assessment), 'historical_baseline'))
        for row in (*baseline.get('deviations', ()), *baseline.get('invocation_metrics', ())):
            measured = baseline_values(row)
            if 'invocation_intervals' in baseline:
                basis = {'After median': f"{row['current']:g} {row['unit']}",
                         'Before median': f"{row['median']:g} {row['unit']}",
                         'Assessment': 'Deviation' if row in baseline['deviations'] else 'No clear deviation'}
            elif 'dates' in row:
                basis = {'Matched dates': ', '.join(row['dates'])}
            elif 'window_us' in row:
                basis = {'Comparable two-minute windows': str(row['intervals']),
                         'Incident window (UTC)': ' to '.join(map(utc, row['window_us'])),
                         'Earlier report counts (oldest first)': ', '.join(map(str, row['reference_windows'])),
                         'Incident reports': [excerpt(record['message']) for record in row['records']]}
            else:
                basis = {'Comparable intervals': str(row['intervals'])}
            if 'timestamp_s' in baseline:
                basis['Incident interval (UTC)'] = (utc_time(baseline['timestamp_s'] - baseline['interval_s'])
                                                    + ' to ' + utc_time(baseline['timestamp_s']))
            originals = row.get('records', [])
            if row.get('details'):
                originals = [*incident_sample, *originals]
            rows.append(Entry((row['label'], measured, row['confidence']), row,
                              {'Recorded value vs median': measured, **basis, **row.get('details', {}),
                               'Evidence': row['reason'], 'First check': row['next_check'], 'Limits': baseline['limit']},
                              navigation={'baseline_records': originals} if originals else None))
        for link in baseline.get('associations', ()):
            originals = [*incident_sample, *link['records']]
            coverage = 'Cgroup metrics available' if link['details'].get('Cgroup measurements') else link['coverage']
            rows.append(Entry((link['unit'], coverage, link['status']), link, link['details'],
                              navigation={'baseline_records': originals} if originals else None))
        for reading in baseline.get('invocation_intervals', ()):
            phase = reading['phase']
            scope = invocation_window(reading)
            index = reading['sample_index']
            originals = [samples[index], *reading['records']] if 0 <= index < len(samples) else reading['records']
            rows.append(Entry((f"{phase} | {utc(reading['end_us'])[11:19]} UTC",
                               'Open interval', reading['status']), reading,
                              {'Recorded interval (UTC)': scope, 'Invocation': reading['invocation_id'] or 'Unverified',
                               'Assessment': reading['status'], 'Evidence': reading['reason'],
                               'Cgroup readings': invocation_values(reading)},
                              navigation={'baseline_records': originals} if originals else None))
        originals = baseline.get('records', [])
        rows.append(Entry(('Coverage and limits', 'Open details', ''), baseline, baseline_detail(baseline),
                          navigation={'baseline_records': originals} if originals else None))
        value_heading = 'After vs before' if 'invocation_intervals' in baseline else 'Recorded vs typical'
        return entry.cells[0], ('Measure', value_heading, 'Confidence'), rows
    if entry.kind=='atop':
        return 'Recorded resource samples',('Sample','UTC interval','Scope'),[
            Entry((str(row['sample_index']),sample_label(row),'Host/boot unverified'),row,sample_view(row)) for row in source['samples']]
    if entry.kind in {'pstore','pstore_archive'}:
        return 'Crash fragments',('Fragment','Signature confidence','Relative path'),[
            Entry((record_label(row),row['confidence'],row.get('relative_path') or 'Not retained'),row,record_view(row)) for row in source['records']]
    if entry.kind=='event_search':
        return 'Broader journal searches',('Search','State','Candidate records','Matched reports'),[
            Entry((row['query'],row['state'],str(row['candidates_examined']),str(len(row['findings']))),row,None,'analysis') for row in source['queries']]
    if entry.kind=='timeline':
        from .evidence_links import timeline_finding
        entries=[]
        for row in source.get('timeline',[]):
            finding=timeline_finding(data,source['timeline'],row)
            detail=finding_view(finding) if finding is not None else {
                'Meaning':'Reference could not be resolved in its original source; no finding was guessed.'}
            detail['Timeline position']=row
            entries.append(Entry((timeline_label(row),row['rule_id'],row['relative_order']),
                                 finding if finding is not None else row,detail,'finding' if finding is not None else 'detail'))
        return 'Selected boot timeline',('Position','Rule','Order'),entries
    return 'Recorded findings',('Finding','Confidence','Source','Meaning'),[
        Entry((row['title'],row['confidence'],entry.cells[0],row['observation']),row,finding_view(row),'finding') for row in source.get('findings',[])]


def detail_text(detail):
    """Prose only; nested originals are opened separately rather than serialized here."""
    lines=[]
    for key,value in detail.items():
        if key in {'Technical details','Original content','Signature line references'}: continue
        lines.append(key)
        if isinstance(value,list): lines.extend('  - '+escaped(v) for v in value if not isinstance(v,(dict,list)))
        elif not isinstance(value,dict): lines.append('  '+escaped(value))
        lines.append('')
    return '\n'.join(lines)


def investigation_entries(data):
    from .investigation import story,examples,finding_detail,excerpt,utc,unclassified_records
    view=story(data)
    answer=Entry(('Investigation answer','Cause '+data.get('root_cause','Unknown').lower(),view['answer'],'Enter for next steps'),data,
        {'Observed':view['answer'],'What you can do':[view['next']],
         'Selected evidence':view['scope'],'Cause':view['cause'],'Last evidence':view['ending'],
         'Missing coverage':view['gaps']})
    rows=[]
    for finding,count,source in examples(data):
        detail=finding_detail(data,finding)
        recovery=finding.get('service_recovery')
        title=finding['title']
        next_step=str(count)+' reports; Enter explains'
        if recovery:
            title=recovery['unit']+' | '+title
            next_step='Start reported. Recovery unverified.' if recovery['status']=='start_observed' else 'Recovery uncertain. Open evidence.'
        rows.append(Entry((title,detail['Recorded evidence'][0].split(' | ',1)[0],
            detail['Recorded evidence'][0].split(' | ',1)[-1],next_step),
            finding,detail,'finding'))
    for record in unclassified_records(data):
        rows.append(Entry(('Unclassified warning/event',utc(record['reference'].get('realtime_us')),
            excerpt(record['message']),'Enter reads actual message'),record,
            {'What it means':'Selected by source metadata; no supported fault meaning or cause was assigned.'},'journal_record'))
    records=data.get('journal_records',[])
    if records:
        last=records[-1]
        rows.append(Entry(('Last retained journal message',utc(last['reference'].get('realtime_us')),
            excerpt(last['message']),'Later conditions unknown'),last,
            {'Recorded message':[utc(last['reference'].get('realtime_us'))+' | '+excerpt(last['message'],2048)],
             'What it means':view['ending'],'What you can do':[view['next']]},'journal_record'))
    if data.get('network_review'):
        source=data['network_review']
        rows.append(Entry(('Network investigation',source['state'],str(len(source['cards']))+' concrete observations','Open peer/port reports, alternatives and originals'),source,None,'network_issues'))
    rows.append(answer)
    return rows


def setting_value(settings,key):
    if key=='boot_selector' and not settings.boot_selector: return 'None (all accessible boots)'
    if key=='investigation_mode' and not settings.investigation_mode: return 'Technical single-boot reader'
    if key in {'since_us','until_us'}:
        from .time_window import display
        return display(getattr(settings,key))
    return str(getattr(settings,key) or 'Not selected')


def workflow_entries(data,settings,*,actions=True,expanded=False):
    from dataclasses import replace
    from .tui_model import Settings
    from .workflows import story
    rows=[]
    if actions:
        for mode,label,scope in (('now','Problems now','Current measurements + last 15 minutes'),
                                 ('period','A selected period','Choose start/end; can span restarts'),
                                 ('before-restart','Before restart','Latest visible previous boot')):
            rows.append(Entry((label,'Start inquiry',scope,'Enter; starts without a boot filter'),mode,None,'investigation_start'))
        rows.append(Entry(('Boot filter (optional)',settings.boot_selector or 'None','Clear for all accessible boots','Enter edits filter; no extra access'),'boot_selector',None,'setting'))
    if data is None:return rows+[replace(collection_entry(5),cells=('Collection','Not collected','Choose a question','No conclusion yet'))]
    view=story(data)
    inquiry_actions, rows = rows, []
    coverage = {'available': 'Read', 'partial': 'Partial evidence', 'unavailable': 'Evidence unavailable'}[data['state']]
    rows.append(Entry(('Investigation answer',coverage,view['assessment'],'Open summary and scope'),data,
        {'What it means':view['answer'],'Scope':view['scope'],'What you can do':[view['next']],
         'Evidence limits':data['limitations']+view['gaps']}))
    from .root_cause import detail as hypothesis_detail, first_check
    if selected := first_check(data):
        case, candidate = selected
        rows.append(Entry(('First check', candidate['assessment'], case['component'] or case['event'],
                           candidate['next_step']), candidate, hypothesis_detail(case, candidate),
                          'root_cause_hypothesis', context=data, navigation={'case': case}))
    elif dns_cases := data.get('dns_investigation', {}).get('cases'):
        case = dns_cases[0]
        rows.append(Entry(('First check', case['assessment'], case['unit'], case['first_check']), case,
                          {'Next check': case['first_check'], 'Why': case['reason'], 'Uncertainty': case['uncertainty']},
                          context=data))
    if 'root_cause_overview' in data:
        overview=data['root_cause_overview']
        count=len(overview['cases'])
        rows.append(Entry(('Root cause overview','Cause unknown',
            f'{count} scoped cases' if count else 'Insufficient evidence',
            'Compare explanations and original evidence'),overview,kind='root_cause_overview',context=data))
    if 'system_changes' in data:
        changes=data['system_changes']
        count=len(changes['rows'])
        rows.append(Entry(('System changes',f'{count} retained' if count else 'No changes retained',
                          'Package, service, configuration and container history','Review changes and incident links'),
                          changes,kind='system_changes',context=data))
    if incidents := data.get('storage_incidents', {}).get('events'):
        from .storage_incidents import detail as incident_detail
        latest = incidents[0]
        rows.append(Entry(('Storage incidents', latest['event'], latest['device'],
                           'Compare timing and evidence'), data['storage_incidents'], incident_detail(data['storage_incidents'])))
    if raid := data.get('raid_history'):
        count = len(raid['events'])
        rows.append(Entry(('RAID history', 'Coverage gaps' if raid['gaps'] else 'Journal reviewed',
                           f'{count} retained events' if count else 'No supported events retained',
                           'Review events and data coverage'), raid, {'Scope': raid['scope']},
                          'raid_history', context=data))
    if backup := data.get('backup_evidence'):
        from .backup_evidence import detail as backup_detail
        recent = backup['events'][0]['result'] if backup['events'] else 'No supported outcome retained'
        rows.append(Entry(('Backup evidence', backup['assessment'], recent, 'Check job, transfer and restore scope'),
                          backup, backup_detail(backup)))
    if recording := data.get('docker_network_recording'):
        from .docker_recording_status import detail as recording_detail

        detail = recording_detail(recording)
        gaps = recording['gap_count']
        if recording['observations_in_window'] is None:
            coverage = 'No selected recording span'
        else:
            coverage = ('1 recording gap' if gaps == 1 else f'{gaps} recording gaps') if gaps else 'No recording gap flagged'
        if event_gaps := recording.get('watcher', {}).get('issue_count'):
            coverage = f'{gaps} cadence gaps | {event_gaps} event gaps'
        state = recording['timer']['state']
        if recording.get('watcher', {}).get('state') == 'Active':
            state = 'Timer and watcher active' if state == 'Active' else 'Event watcher active'
        rows.append(Entry(('Docker IP recording', state,
                           f"{detail['Latest saved observation']} | {coverage}", 'Open archive coverage'),
                          recording, detail, context=data))
    if dns := data.get('dns_investigation'):
        assessed = dns['cases']
        first = next(iter(assessed), None)
        rows.append(Entry(('DNS and local resolver', first['assessment'] if first else 'Unknown',
                           f"{dns['matching_cases']} retained reports" if first else 'No supported failure retained',
                           'Review DNS evidence and coverage'), dns,
                          {'Scope': dns['scope'], 'Coverage': dns['coverage'], 'Partial evidence': dns['partial']},
                          'dns_investigation', context=data))
    measured=[]
    detail_start = len(rows)
    for name,source in data['current'].items():
        page=1 if name=='health' else 2
        for row in page_table(page,source,Settings())[1]:
            current=replace(row,cells=(row.cells[0],row.cells[1],'Current snapshot: '+row.cells[2],row.cells[3]),context=source)
            (rows if row.cells[2] in {'Critical','Review'} else measured).append(current)
    from .recording_presentation import baseline_labels, investigation_baselines

    for child in data['investigations']:
        for row in investigation_entries(child):rows.append(replace(row,context=child))
        for title, baseline in investigation_baselines(child):
            observed, confidence = baseline_labels(baseline)
            rows.append(Entry((title, confidence, observed, baseline['next_check']),
                              baseline, None, 'historical_baseline', child))
        if child.get('atop',{}).get('state') in {'available','partial','unavailable'}:
            recording=child['atop']
            rows.append(Entry(('Recorded resources',recording['state'].capitalize(),
                str(len(recording['samples']))+' retained Atop samples','Open recording and coverage'),
                recording,None,'atop',child))
        rows.append(Entry(('More evidence for this source',child['state'],str(child['records_examined'])+' retained tail records',
                          'Enter for all groups, source coverage and boot-local chronology'),child,None,'scope_details',child))
    rows.extend(measured)
    if source := data.get('sysstat'):
        rows.append(Entry(('Sysstat history', source['state'].capitalize(), source['reason'],
                           'Open intervals, measurements and coverage'), source, kind='sysstat'))
    if data.get('uninterpreted_records'):
        rows.append(Entry(('Uninterpreted retained records',str(data['omitted_boot_scopes'])+' additional boot identities',
            'Interpretation cap reached','Choose a boot to investigate within the same period'),
            data['uninterpreted_records'],None,'omitted_boots',context=data))
    for name,source in data['query_coverage'].items():
        rows.append(Entry(('Source coverage: '+name,source['state'].capitalize(),str(source['records_retained'])+' retained records',
            'Limit reached; evidence incomplete' if source['record_limit_reached'] else source['parse_state']),source,
            {'What it means':'Per-query global cap across boots; readable empty, invalid and unavailable results remain distinct.','Observed':source}))
    for key in ('pstore','pstore_archive','atop'):
        if key in data:rows.append(Entry((key,data[key]['state'],'Independent optional evidence','Enter inspects retained source'),data[key],None,key))
    if expanded:
        return rows + inquiry_actions

    # Keep decisions and original findings easy to reach. Full evidence has its own view.
    all_details = rows[detail_start:]
    important = [row for row in all_details if row.kind == 'finding'
                 or row.cells[2] in ('Current snapshot: Critical', 'Current snapshot: Review')]
    recordings = [row for row in all_details if row.kind in {'atop', 'historical_baseline', 'sysstat'}]
    visible = rows[:detail_start] + important[:4] + recordings
    visible.append(Entry(('All evidence and coverage', 'Open details',
                          'Findings, timeline, measurements and source limits', 'Enter opens all retained evidence'),
                         data, kind='investigation_details'))
    return visible + inquiry_actions
