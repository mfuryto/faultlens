"""Compare retained RAID events with an independently collected current array."""
from dataclasses import replace

from .raid_identity import sysfs_wwn

DAY_US = 24 * 60 * 60 * 1_000_000
LIMIT = ('A kernel array name can be reused. Even a matching member WWN identifies a disk, '
         'while array continuity remains unverified. Current readings apply only to the current snapshot.')


def followup_settings(settings, now_us):
    mode = settings.investigation_mode
    start, end = settings.since_us, settings.until_us
    if mode != 'before-restart' and not (mode == 'period' and start and end):
        mode, start, end = 'period', str(max(0, now_us - DAY_US)), str(now_us)
    return replace(settings, investigation_mode=mode, since_us=start, until_us=end,
                   search_events=True, search_ssh=False, search_firewall=False, atop_date='',
                   atop_extended=False, sysstat_history=False, pstore=False, pstore_archive=False)


def relationship(array, event):
    name_match = array['name'] == event['array']
    identity = event.get('historical_identity') or {}
    historic_wwn = identity.get('identifiers', {}).get('wwn') if identity.get('status') == 'Identified' else None
    # Recovery events can point to an earlier disabled member. The WWN still
    # belongs to that historical disk, even if it is no longer a member today.
    historical_member = event.get('member') or (event.get('historical_health') or {}).get('member')
    member_links = {member['name']: sysfs_wwn(member['disk_link'].get('wwid'))
                    for member in array['members'] if member.get('disk_link')}
    current_member_wwn = member_links.get(historical_member)
    if name_match and historic_wwn and current_member_wwn and historic_wwn != current_member_wwn:
        elsewhere = (' The historical WWN appears under another member name.' if historic_wwn in member_links.values() else '')
        return {'state': 'Uncertain | different member WWN',
                'reason': 'This member name now points to a different WWN.' + elsewhere + ' ' + LIMIT}
    if historic_wwn and historic_wwn in member_links.values():
        if name_match:
            return {'state': 'Name and member WWN match',
                    'reason': 'The same array name and a member WWN match the historical report. ' + LIMIT}
        return {'state': 'Related disk only',
                'reason': 'A member WWN matches under a different array name. The disk may have moved to another array. ' + LIMIT}
    if not name_match:
        return None
    return {'state': 'Possible | name match',
            'reason': 'The current and historical records share an array name. No member WWN corroborates the link. ' + LIMIT}


def related_history(array, history):
    events, associations = [], []
    for event in history['events']:
        if match := relationship(array, event):
            events.append(event)
            associations.append(match)
    return {**history, 'events': events, 'associations': associations, 'focus_array': array['name']}


def current_candidates(event, snapshot):
    source = snapshot.get('filesystems') or {}
    raid = source.get('raid') or {'state': 'unavailable', 'arrays': [], 'issues': [], 'limitations': []}
    named, other = [], []
    for array in raid['arrays']:
        if match := relationship(array, event):
            (named if array['name'] == event['array'] else other).append({'array': array, 'relationship': match})
    message = ('The current RAID inventory could not be read.' if raid['state'] == 'unavailable' else
               'No related array was found in the current inventory.' if not named and not other else
               'Open a current array to inspect its separately sampled storage evidence.')
    if raid['state'] == 'partial':
        message += ' The current inventory has coverage gaps.'
    return {'state': raid['state'], 'candidates': named + other, 'time': source.get('finished_at') or snapshot.get('collected_at'),
            'raid': raid, 'message': message, 'historic_name': event['array']}
