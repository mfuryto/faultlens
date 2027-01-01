"""Conservative tolerance of additional member losses in the observed md geometry."""
from math import gcd

STRIPED = {'raid0', 'linear'}
PARITY_MEMBERS = {'raid4': 1, 'raid5': 1, 'raid6': 2}
STABLE_ACTIONS = {'idle', 'check', 'recover', 'recovery'}


def near_margin(count, in_sync, layout):
    if layout is None:
        return None
    near = layout & 0xff
    if layout >> 8 != 1 or not 2 <= near <= count:
        return None
    # Each successive logical chunk starts near slots further along the ring.
    # gcd gives the period even when the member count is not a multiple of near.
    copies = min(sum((start + offset) % count in in_sync for offset in range(near))
                 for start in range(0, count, gcd(count, near)))
    return copies - 1


def evaluate(row):
    def unknown(reason):
        return {'state': 'unknown', 'additional_member_losses': None, 'reason': reason}

    def known(margin, reason):
        return {'state': 'known', 'additional_member_losses': margin, 'reason': reason}

    if row['assessment'] not in {'active', 'degraded'}:
        return unknown('A stable active array and its membership were not established.')
    level = row['level']
    action = row['action']
    if row.get('reshaping') is True or action == 'reshape':
        return unknown('The array geometry is changing or retains a reshape position.')
    if level in STRIPED:
        return known(0, 'This RAID level has no mirror or parity protection.')
    if row.get('reshaping') is None or row.get('resync_pending') is not False or action not in STABLE_ACTIONS:
        return unknown('Synchronization or reshape state does not establish a settled layout with usable copies.')

    count = row['expected_members']
    members = row['members']
    if not count or count > 128 or not row['members_complete']:
        return unknown('The RAID member inventory is incomplete.')
    in_sync = set()
    for member in members:
        slot, flags = member['slot'], member['flags']
        if not member['slot_known'] or flags is None or (slot is not None and not 0 <= slot < count):
            return unknown('One or more member slots or states could not be verified.')
        if slot is not None and 'in_sync' in flags and 'faulty' not in flags:
            if {'blocked', 'write_error', 'spare', 'journal'}.intersection(flags):
                return unknown('A member marked in sync also reports a state that leaves its usable copy uncertain.')
            in_sync.add(slot)
    missing = count - len(in_sync)
    if missing != row['degraded_members']:
        return unknown('The kernel degradation count and in-sync slots disagree.')
    if level == 'raid1':
        margin = len(in_sync) - 1
        reason = 'Based on the number of distinct in-sync mirror slots.'
    elif level in PARITY_MEMBERS:
        margin = PARITY_MEMBERS[level] - missing
        reason = 'Based on parity protection minus slots without an in-sync member.'
    elif level == 'raid10':
        margin = near_margin(count, in_sync, row.get('layout'))
        if margin is None:
            return unknown('RAID10 needs a verified near-only layout and in-sync slots for this calculation.')
        reason = 'Based on the RAID10 chunk group with the fewest remaining in-sync copies.'
    else:
        return unknown('This RAID layout has no supported tolerance calculation.')
    if margin < 0:
        return unknown('The reported in-sync slots do not establish a surviving copy for all data.')
    return known(margin, reason)
