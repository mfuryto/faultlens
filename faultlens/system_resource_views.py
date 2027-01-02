"""Readable current process/filesystem evidence; no process control or storage repair."""
from .presentation import size


def process_errors(snapshot):
    kinds=snapshot.get('errors_by_kind',{})
    if not kinds:return 'Read-error categories not reported'
    labels={'vanished':'exited/disappeared','access_denied':'access denied','unsupported':'unsupported records','other_io':'other read errors'}
    return ', '.join(str(kinds.get(key,0))+' '+label for key,label in labels.items() if kinds.get(key,0)) or 'No classified read errors'


def process_order(source):
    return sorted(source['rows'],key=lambda row:(-(row['cpu_percent'] if row['cpu_percent'] is not None else -1),-row['rss_bytes'],row['pid']))


def process_detail(row,source):
    cpu=(str(row['cpu_percent'])+'% of one logical CPU over '+str(round(row['interval_s'],4))+' s') if row['cpu_percent'] is not None else 'Not comparable; new/reused PID or incomplete interval'
    states={'R':'running','S':'sleeping','D':'uninterruptible wait','Z':'exited, not yet reaped','T':'stopped','t':'tracing stop','I':'idle kernel thread'}
    return {'Observed':'PID '+str(row['pid'])+' | '+row['name']+' | '+states.get(row['process_state'],'unclassified process state '+row['process_state']),
            'CPU sample':cpu,'Resident memory (RSS)':size(row['rss_bytes']),
            'Virtual address space':size(row['virtual_bytes'])+'; not resident memory',
            'Reported service association':row['service'] or 'Not established; inspect original cgroup state',
            'What it means':'Current process evidence only. CPU can exceed 100% for multithreaded work. RSS can include shared pages; it is not unique/private memory or a cgroup limit.',
            'What you can do':['Compare this process with the symptom and repeat the sample. Open the reported system service if available; no process is signaled or stopped.',
                'For an earlier incident, use retained recordings and logs. Current process state does not reconstruct earlier resource pressure.'],
            'Evidence limits':source['limitations']}


def filesystem_assessment(row):
    state = capacity_assessment(row)
    if state != 'Critical' and (row.get('ext4') or {}).get('errors_count'):
        return 'Review'
    return state


def capacity_assessment(row):
    if row['state']=='not_probed':return 'Info'
    if row['state']!='available':return 'Gap'
    values=row['capacity']
    if row['read_only'] or values['read_only_flag']:return 'Info'
    raw=values['raw'];ratios=[(raw['f_blocks']-raw['f_bfree'],raw['f_blocks']-raw['f_bfree']+raw['f_bavail']),
                            (raw['f_files']-raw['f_ffree'],raw['f_files']-raw['f_ffree']+raw['f_favail'])]
    if any(total>0 and used*100>=total*95 for used,total in ratios):return 'Critical'
    if any(total>0 and used*100>=total*90 for used,total in ratios):return 'Review'
    return 'Measured'


def filesystem_order(source):
    rank={'Critical':0,'Review':1,'Gap':2,'Measured':3,'Info':4}
    return sorted(source['rows'],key=lambda row:(rank[filesystem_assessment(row)],row['target'],row['mount_id']))


def filesystem_detail(row,source):
    values=row['capacity'];state=capacity_assessment(row)
    if values is None:
        reasons={'filesystem_type_not_probed':'This filesystem type is listed without capacity measurements.',
                 'unprobed_mount_ancestor':'A parent mount is outside the safe probe scope; capacity was not measured.',
                 'probe_limit_reached':'The capacity-probe limit was reached; this mount was not measured.',
                 'inaccessible_changed_or_unsupported':'The mount could not be measured with existing access and identity checks; it may have changed or be unsupported.'}
        observed=reasons.get(row['reason'],'Capacity could not be assessed.')
        measurements=['No capacity or inode values were substituted.']
    else:
        observed=('Read-only status was reported; it may be intentional.' if row['read_only'] or values['read_only_flag'] else
                  'Capacity/inode review threshold reached.' if state in {'Critical','Review'} else 'No configured capacity/inode threshold reached for this sampled mount.')
        measurements=['Size '+size(values['total_bytes'])+'; available to ordinary users '+size(values['available_bytes']),
            'Space used: '+(str(values['user_used_percent'])+'%' if values['user_used_percent'] is not None else 'Not reported; no denominator'),
            'Inodes used: '+(str(values['inode_used_percent'])+'%; '+str(values['available_inodes'])+' available' if values['inode_used_percent'] is not None else 'Not assessed; no inode denominator reported')]
    if row['filesystem_type'] == 'ext4' and values is not None:
        from .investigation import utc
        stats = row.get('ext4')
        if stats is None:
            measurements.append('ext4 error history unavailable.')
        elif stats['errors_count']:
            observed = f"ext4 retains {stats['errors_count']} errors. " + observed
            for label in ('first', 'last'):
                stamp = stats[label + '_error_time']
                measurements.append(label.title() + ' retained error | ' + (utc(stamp * 1000000) if stamp else 'Unknown'))
            measurements.append('Review Storage incidents in Investigate for the same period. Errors can predate this mount.')
        else:
            measurements.append('Zero ext4 errors retained. Filesystem integrity remains unverified.')
    return {'Observed':row['target']+' | '+row['filesystem_type']+' | '+observed,
            'Measurements':measurements,'What it means':'Capacity/inode evidence for this reported mount only. Mounts can share storage; reserved space, quotas, permissions and container scope affect interpretation. This is not a filesystem or hardware integrity check.',
            'What you can do':['Review the affected mount, file growth, inode use, retention and intended read-only policy before making changes. No files are deleted and no repair is run.',
                'A missing inode denominator or a mount excluded from probing alone does not indicate a fault or require a configuration change.'],
            'View thresholds':'Writable mounts only: review at 90%, critical at 95%, using exact ratios before display rounding.',
            'Evidence limits':source['limitations']}


def raid_operation(row):
    action = row['action']
    if action is None:
        return 'Unknown'
    labels = {'idle': 'Idle', 'recover': 'Rebuilding', 'recovery': 'Rebuilding',
              'resync': 'Resyncing', 'reshape': 'Reshaping', 'check': 'Checking',
              'repair': 'Repairing', 'frozen': 'Frozen', 'delayed': 'Delayed'}
    label = labels.get(action, 'Unknown (' + action + ')')
    if (progress := row['progress']) is not None:
        label += f" | {progress['percent']:g}%"
    sync = row.get('sync') or {}
    if sync.get('state') == 'paused' and action not in {'frozen', 'delayed'}:
        return label + ' | Paused'
    if (speed := sync.get('speed_kib_s')) is not None:
        label += ' | ' + raid_speed(speed)
    return label


def raid_speed(speed):
    return f'{speed / 1024:.1f} MiB/s' if speed >= 1024 else f'{speed:g} KiB/s'


def raid_sync_detail(sync):
    if sync is None:
        return {}
    speed, eta = sync['speed_kib_s'], sync['eta_seconds']
    remaining = 'Unknown'
    if sync['state'] == 'completed_range':
        remaining = 'Reported range complete'
    if eta is not None:
        hours, minutes = divmod((eta + 59) // 60, 60)
        remaining = f'About {hours} h {minutes} min' if hours else f'About {minutes} min'
        remaining += ' at the current rate'
    return {'Kernel speed': raid_speed(speed) if speed is not None else 'Unknown',
            'Estimated time left': remaining, 'Progress evidence': sync['reason']}


def raid_watch_detail(report):
    assessment = report['assessment']
    state = {'possible_stall': 'Possible stall', 'advancing': 'Advancing', 'paused': 'Paused', 'unknown': 'Unknown'}
    result = {'Array': report['array'], 'Operation': raid_operation(report),
              **raid_sync_detail(report['sync']), 'Assessment': state[assessment['state']],
              'Observed interval': f"{assessment['elapsed_seconds']:g} s | {report['samples']} readings",
              'Assessment evidence': assessment['reason']}
    if (speed := assessment['observed_speed_kib_s']) is not None:
        result['Average progress speed'] = raid_speed(speed)
    result['Evidence limits'] = report['limit']
    return result


def raid_member_slot(member):
    if member['slot'] is not None:
        return str(member['slot'])
    return 'Unassigned' if member['slot_known'] else 'Unknown'


def raid_member_state(member):
    return ', '.join(member['flags']) if member['flags'] is not None else 'Unknown'


def raid_member_association(member):
    if (link := member.get('disk_link')) is None:
        return 'Uncertain'
    return 'WWID reported' if link['wwid'] else 'Current boot only'


def raid_member_detail(member):
    link = member.get('disk_link')
    detail = {'Member': member['name'], 'Slot': raid_member_slot(member), 'Kernel state': raid_member_state(member),
              'Disk association': raid_member_association(member)}
    if link is None:
        detail['Coverage'] = 'The link to a supported native disk could not be verified. Refresh Storage for current evidence.'
    else:
        detail['Whole disk (major:minor)'] = link['disk_device']
        detail['Hardware identity (WWID)'] = link['wwid'] or 'Unavailable'
        detail['Next check'] = 'Read device health to recheck the member and disk before requesting SMART/NVMe evidence.'
    return detail


def filesystem_impact_detail(impact):
    layers = {'lvm': 'LVM ', 'crypt': 'dm-crypt ', 'mapper': 'Device mapper ', 'partition': 'Partition '}
    filesystems = []
    for mount in impact['filesystems']:
        route = ' -> '.join(layers.get(node['kind'], '') + node['name'] for node in mount['path'])
        state = 'Supported' if mount['state'] == 'supported' else 'Uncertain'
        text = f"{mount['target']} ({mount['filesystem_type']}) | {state} | {route}"
        if mount['state'] == 'uncertain':
            text += ' | ' + mount['reason']
        filesystems.append(text)
    coverage = list(impact['issues'])
    if impact['state'] == 'unknown':
        coverage.insert(0, 'Filesystem impact could not be verified.')
    return {'Affected filesystems': filesystems or ['No mounted filesystem could be linked to this array.'],
            'Filesystem coverage': [*coverage, impact['scope']]}


def raid_service_detail(impact):
    lines = []
    for service in impact['services'][:6]:
        for mount in service['mounts'][:3]:
            state = 'Observed' if mount['state'] == 'supported' else 'Uncertain'
            evidence = ('Matching filesystem device in another mount namespace'
                        if mount['evidence'] == 'namespace_device' else 'Open file or directory on the mounted filesystem')
            if mount['filesystem_link'] == 'uncertain':
                evidence += ' | Filesystem link to RAID is uncertain'
            lines.append(f"{service['unit']} | {mount['target']} | {state} | {evidence}")
    if len(impact['services']) > 6 or any(len(service['mounts']) > 3 for service in impact['services'][:6]):
        lines.append('Open Services for all retained matches.')
    detail = {'Potentially affected services': lines or ['No service use was established by this sample.']}
    if sampled_at := impact.get('collected_at'):
        detail['Service evidence collected at (UTC)'] = sampled_at
    detail['Service evidence coverage'] = [*impact['issues'], impact['scope']]
    return detail


def raid_mismatch(row):
    return row.get('consistency', {}).get('state') == 'mismatch'


def consistency_detail(row):
    item = row.get('consistency', {})
    state = item.get('state')
    if state == 'not_applicable':
        return {'Consistency': 'No redundant copies or parity to compare for this layout.'}
    count = item.get('mismatch_sectors')
    if count:
        result = f'{count} sectors reported by md. This does not identify a bad disk or establish data loss.'
    elif count == 0:
        result = 'Zero reported. A completed full check has not been verified.'
    else:
        result = 'Unknown. No stable mismatch count was available.'
    if row['action'] in {'check', 'repair', 'resync'}:
        result += ' Operation in progress. Recheck after completion.'
    return {'Consistency': result, 'Consistency policy': item.get('policy') or 'Unknown',
            'Last sync action': (item.get('last_action') or 'Unknown') + ' | Check RAID history for completion or interruption.'}


def raid_summary(row):
    from .raid_progress import OPERATIONS
    from .raid_redundancy import evaluate

    redundancy = row.get('redundancy') or evaluate(row)
    margin = redundancy['additional_member_losses']
    if margin is None:
        remaining = 'Unknown'
    elif margin == 0:
        remaining = 'No guaranteed margin'
    else:
        remaining = '1 additional member' if margin == 1 else f'{margin} additional members'
    if row['array_state'] == 'broken' or row['assessment'] == 'inactive':
        step = 'Check member availability and Read RAID metadata before considering assembly or repair.'
    elif row['assessment'] == 'unknown':
        step = 'Refresh Storage and compare Members with Read RAID metadata.'
    elif raid_mismatch(row) and row['action'] not in OPERATIONS:
        step = 'Verify backups and member health. Check the last consistency operation before considering repair.'
    elif row['action'] in OPERATIONS:
        step = 'Open Watch progress to see whether the operation is advancing.'
        if margin == 0:
            step += ' Verify the affected filesystems have a usable backup.'
    elif row['action'] in {'frozen', 'delayed', 'reshape'}:
        step = 'Check the reported operation and RAID journal before taking action.'
    elif row['assessment'] == 'degraded':
        step = 'Open Members and verify the missing or failed disk by WWN before acting.'
    elif margin is None:
        step = 'Check the layout and member roles with Read RAID metadata.'
    elif margin == 0:
        step = 'Verify backup coverage for the affected filesystems.'
    else:
        step = 'If a storage symptom persists, inspect the affected mount and member health.'
    faulty = [item['name'] for item in row['members'] if 'faulty' in (item['flags'] or [])]
    affected = []
    if faulty:
        affected.append('Faulty members | ' + ', '.join(faulty))
    if slots := row['missing_slots']:
        affected.append('Unoccupied slots | ' + ', '.join(map(str, slots)))
    if row['degraded_members']:
        affected.append(f"{row['degraded_members']} member slots reported degraded")
    impact = row.get('filesystem_impact')
    if impact is None:
        affected.append('Direct mounts | ' + ', '.join(row['mounts']) if row['mounts'] else
                        'No direct mount matched. Filesystem impact is unknown.')
    return {'Remaining redundancy': remaining, 'First check': step,
            **consistency_detail(row),
            **({'Before any intervention': [
                'Confirm a tested restore covers the affected mounts. Review Investigate → Backup evidence.',
                'Match the WWN, array UUID and event counters in Members and Read RAID metadata.',
                'Check RAID history, disk health and consistency again after any ongoing operation ends.'
            ]} if row['assessment'] != 'active' or raid_mismatch(row) or row['action'] in OPERATIONS else {}),
            **({'Affected': affected} if affected else {}),
            **(filesystem_impact_detail(impact) if impact is not None else {}),
            **(raid_service_detail(row['service_impact']) if 'service_impact' in row else {}),
            'Redundancy evidence': redundancy['reason'] +
            ' This is the reported layout’s tolerance of arbitrary additional member losses. Shared physical disks and controllers can reduce protection.'}


def raid_detail(row, source):
    def known(value):
        return 'Unknown' if value is None else str(value)

    members = [f"{member['name']} | Slot {raid_member_slot(member)} | {raid_member_state(member)}"
               for member in row['members']]
    missing = row['missing_slots']
    condition = 'Broken' if row['array_state'] == 'broken' else row['assessment'].capitalize()
    return {'Array': row['name'] + ' | ' + known(row['level']),
            'Condition': condition, **raid_summary(row),
            'Kernel array state': known(row['array_state']),
            'Expected members': known(row['expected_members']), 'Kernel degradation count': known(row['degraded_members']),
            'Members': members or ['No member details available.'],
            'Unoccupied slots': 'Unknown' if missing is None else ', '.join(map(str, missing)) or 'None reported',
            'Operation': raid_operation(row), **raid_sync_detail(row.get('sync')),
            'Coverage': source['issues'] + row['issues'], 'Evidence limits': source['limitations']}


def decisions(data):
    from .current_views import Decision
    result=[]
    source=data.get('processes')
    if source is not None:
        readable=source['state'] in {'available','partial'};rows=process_order(source)
        compared=[row for row in rows if row['cpu_percent'] is not None]
        value=str(len(rows))+' retained processes' if readable else 'Could not be assessed'
        meaning='Open ranked PID/name/CPU/RSS rows and reported cgroup service associations. These are current bounded samples, not verified causes.'
        if compared:value+='; highest CPU '+str(compared[0]['cpu_percent'])+'% (one CPU)'
        if rows:
            largest=max(rows,key=lambda row:row['rss_bytes'])
            meaning+=' Largest retained RSS: '+largest['name']+' (PID '+str(largest['pid'])+'), '+size(largest['rss_bytes'])+'.'
        result.append(Decision('Processes',value,'Gap' if not rows else 'Partial' if source['state']=='partial' else 'Measured' if readable else 'Gap',meaning,source,
            {'What it means':meaning,'What you can do':['Open processes, compare actual intervals and repeat during the symptom. No process is controlled.'],
             'Sampling coverage':['Retained '+str(len(rows))+' rows; '+str(source['coverage'].get('uncomparable_rows',0))+' CPU comparisons could not be established.',
                 'Before: '+process_errors(source['coverage'].get('before',{}))+'. After: '+process_errors(source['coverage'].get('after',{}))+'. Gaps are not zero usage.',
                 'Any process/enumeration cap limits which PIDs could be examined; all retained rows remain accessible.'],
             'Evidence limits':source['limitations']},'processes'))
    if (source := data.get('filesystems')) is not None:
        result.extend(storage_decisions(source))
    return result


def raid_order(raid):
    rank = {'degraded': 1, 'inactive': 2, 'unknown': 3, 'active': 4}
    return sorted(raid['arrays'], key=lambda row: 0 if row['array_state'] == 'broken'
                  else 2 if raid_mismatch(row) else rank[row['assessment']])


def storage_decisions(source):
    """Keep inventory coverage separate from individual capacity warnings."""
    from .current_views import Decision

    result = []
    if (raid := source.get('raid')) is not None:
        arrays = raid['arrays']
        attention = sum(row['assessment'] in {'degraded', 'inactive'} or row['array_state'] == 'broken'
                        or raid_mismatch(row) for row in arrays)
        assessment = ('Review' if attention else 'Gap' if raid['state'] == 'unavailable' else
                      'Partial' if raid['state'] == 'partial' else 'Info')
        value = (f'{len(arrays)} visible' if arrays else 'None visible' if raid['state'] == 'available'
                 else 'Could not be assessed')
        if attention:
            value += f' | {attention} for review'
        result.append(Decision('Linux RAID arrays', value, assessment,
            'Open an array for redundancy, affected filesystems, services and member health.', raid,
            {'Coverage': raid['issues'], 'Evidence limits': raid['limitations']}, 'raid_arrays'))

    rows = filesystem_order(source)
    assessed = sum(row['state'] == 'available' for row in rows)
    flagged = [row for row in rows if filesystem_assessment(row) in {'Critical', 'Review'}]
    value = (f'{assessed} of {len(rows)} mounts sampled' if source['state'] in {'available', 'partial'}
             else 'Could not be assessed')
    if flagged:
        value += f' | {len(flagged)} for review'
    assessment = 'Gap' if not assessed else 'Partial' if source['state'] == 'partial' else 'Measured'
    result.append(Decision('Filesystems', value, assessment,
        'Open a mount to check space, inodes and device health where supported.', source,
        {'Coverage': [value, str(sum(row['state'] == 'not_probed' for row in rows)) + ' mounts were not probed.'],
         'What you can do': ['Inspect the affected mount. Shared and bind mounts can report the same capacity.'],
         'Evidence limits': source['limitations']}, 'filesystems'))

    def percent(value):
        return str(value) + '%' if value is not None else 'unassessed'

    for row in flagged:
        detail = filesystem_detail(row, source)
        values = row['capacity']
        value = 'Space ' + percent(values['user_used_percent']) + ' | inodes ' + percent(values['inode_used_percent'])
        if count := (row.get('ext4') or {}).get('errors_count'):
            value = f'ext4 retained errors {count} | ' + value
        result.append(Decision(row['target'], value, filesystem_assessment(row), detail['Observed'], row, detail, 'filesystem'))
    return result


DISK_HEALTH = {'not_checked': 'Not checked', 'unsupported': 'Unsupported', 'uncertain': 'Uncertain',
               'warning': 'Warning', 'reported_pass': 'Reported pass', 'skipped': 'Skipped',
               'unavailable': 'Unavailable', 'unknown': 'Unknown'}


def disk_assessment(report):
    """Keep the follow-up recommendation separate from the device verdict."""
    from .device_health import ATA_SECTOR_WARNING, NVME_MEDIA_WARNING

    metrics = report['metrics']
    reasons = []
    for key, label in (('Current_Pending_Sector', 'Pending sectors'),
                       ('Offline_Uncorrectable', 'Offline uncorrectable'),
                       ('media_errors', 'Cumulative media errors'),
                       ('Reallocated_Sector_Ct', 'Reallocated sectors')):
        if value := metrics.get(key):
            reasons.append(f'{label} {value}')
    if metrics.get('percentage_used', 0) >= 100:
        reasons.append(f"Estimated endurance used {metrics['percentage_used']}%")
    if metrics.get('available_spare', 100) < metrics.get('available_spare_threshold', 0):
        reasons.append(f"Spare {metrics['available_spare']}% below {metrics['available_spare_threshold']}%")
    if report['state'] == 'warning':
        # The counts above already explain the generic sector and media warnings.
        other = [text for text in report['warnings'] if text not in (ATA_SECTOR_WARNING, NVME_MEDIA_WARNING)]
        reasons = other[:1] + reasons
        return ('Warning', ' | '.join(reasons) or report['reason'],
                'Verify backups and redundancy. Compare the warnings with recent I/O errors and earlier readings.')
    if reasons:
        if report['state'] == 'unknown':
            reasons.append('SMART verdict unknown')
        return ('Review', ' | '.join(reasons),
                'Compare with earlier readings and the device limits. A single counter cannot show a trend.')
    return DISK_HEALTH[report['state']], report['reason'], None


def disk_view(row, source, report=None):
    from .device_health import detail as health_detail

    health = DISK_HEALTH[report['state'] if report else row['health']]
    method = {'ata': 'ATA SMART', 'nvme': 'NVMe', None: 'No direct read'}[row['protocol']]
    capacity = size(row['size_bytes']) if row['size_bytes'] is not None else 'Unknown size'
    if row['state'] == 'uncertain':
        identity = 'Disk changed or disappeared during collection. Refresh Storage.'
    elif row['wwid']:
        identity = 'WWID ' + row['wwid']
    elif row['diskseq']:
        identity = 'Kernel disk sequence ' + str(row['diskseq']) + ' (current boot only)'
    else:
        identity = 'Kernel device name and number only. They can be reused.'
    checks = {'unsupported': 'Direct ATA or PCIe NVMe access could not be established. Disk health is unknown.',
              'uncertain': 'Disk identity could not be verified for a health check. Refresh Storage.',
              'not_checked': 'Choose Read device health to check this disk with smartctl.'}
    detail = {'Disk health': health, 'Health source': method}
    if report:
        health, reason, advice = disk_assessment(report)
        if advice:
            detail.update({'Follow-up': reason, 'Next check': advice})
        detail.update(health_detail(report))
    else:
        detail['Next check'] = checks[row['health']]
    arrays = [item['name'] + (' (uncertain)' if item['state'] == 'uncertain' else '') for item in row['arrays']]
    paths, mounts = [], []
    for link in row['filesystems']:
        layers = {'lvm': 'LVM ', 'crypt': 'dm-crypt ', 'mapper': 'Device mapper '}
        route = ' -> '.join(layers.get(n['kind'], '') + n['name'] for n in link['path'])
        target = link['target']
        state = 'Supported' if link['state'] == 'supported' else 'Uncertain'
        paths.append(f"{target} ({link['filesystem_type']}) | {state} | {route}" +
                     (' | ' + link['reason'] if link['reason'] else ''))
        mounts.append(target + (' (?)' if link['state'] == 'uncertain' else ''))
    detail.update({'Disk': f"{row['name']} ({row['device']}) | {capacity}", 'Model': row['model'] or 'Unknown',
                   'Identity': identity, 'Linux RAID dependencies': ', '.join(arrays) or 'None established',
                   'Mounted filesystems': paths or ['No mount link established. Disk use remains unknown.'],
                   'Inventory coverage': [*source['coverage']['issues'], *source['limitations']]})
    usage = ' | '.join(filter(None, [', '.join(arrays), ', '.join(mounts)])) or 'No link found'
    return (row['name'] + ' | ' + capacity, method, health, usage), detail
