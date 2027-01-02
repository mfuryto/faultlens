"""Bounded local backup reports. Never read rclone configuration or contact a remote."""
import re

from .investigation import utc
from .journal import RCLONE_EXECUTABLES as RCLONE, entries, evidence_record
from .storage_incidents import retained

BACKUP_UNIT = re.compile(r'(?:[\w.-]+[-_.])?(?:backup|rclone)(?:[-_.@][\w.@-]+)?\.service', re.I)
COMPLETED = 'Backup completion reported'
AUTH = 'Authentication failed'
FAILURE = 'Transfer failure reported'
COPY = 'Individual transfer reported'
CHECK = 'Comparison reported zero differences'
MISMATCH = 'Comparison found differences'
PROGRESS = 'Transfer statistics only'
FAILED = {AUTH, FAILURE, MISMATCH, 'Backup failure reported'}
PREFIX = '[FaultLens rclone summary] '
LIMIT = 24


def classify(text):
    if not isinstance(text, str) or len(text) > 8192:
        return None
    if re.search(r'\binvalid_grant\b|token has been expired or revoked|failed to (?:refresh|renew) token|'
                 r'authentication failed|unauthorized_client', text, re.I):
        return AUTH
    if re.search(r'\b[1-9][0-9]* differences? found\b', text):
        return MISMATCH
    if re.search(r'\bFailed to (?:copy|sync|move|transfer|create file system|check|list)\b|'
                 r'\bErrors:\s+[1-9][0-9]*\b|\bAttempt [0-9]+/[0-9]+ failed\b', text, re.I):
        return FAILURE
    if re.search(r'(?:^|: )0 differences found\s*$', text):
        return CHECK
    if re.search(r': Copied \((?:new|replaced existing|server-side copy)\)\s*$', text):
        return COPY
    if re.search(r'\b(?:Transferred|Errors):\s+[0-9]', text):
        return PROGRESS
    return None


def sanitize(item):
    """Replace rclone output before partitioning, including omitted boot scopes."""
    if item.get('_COMM') != 'rclone' and item.get('_EXE') not in RCLONE:
        return False
    item['MESSAGE'] = PREFIX + (classify(item.get('MESSAGE')) or 'Outcome unknown')
    return True


def outcome(row):
    meta = row['metadata']
    fields = row.get('unit_metadata', {})
    unit = fields.get('_SYSTEMD_UNIT')
    invocation = fields.get('_SYSTEMD_INVOCATION_ID')
    message = row['message'].strip()
    if meta['transport'] not in {'stdout', 'journal', 'syslog'}:
        return None
    if meta['comm'] == 'rclone' and meta.get('runtime_executable') in RCLONE:
        label = message.removeprefix(PREFIX)
        if label in {AUTH, FAILURE, COPY, CHECK, MISMATCH, PROGRESS}:
            return label, unit, invocation
    if unit and BACKUP_UNIT.fullmatch(unit):
        if re.fullmatch(r'Backup (?:completed successfully|succeeded)\.?', message, re.I):
            return COMPLETED, unit, invocation
        if re.fullmatch(r'Backup failed\.?', message, re.I):
            return 'Backup failure reported', unit, invocation
    if meta['comm'] == 'systemd' and meta['pid'] == '1' and meta['uid'] == '0':
        target = fields.get('UNIT')
        if target and BACKUP_UNIT.fullmatch(target) and message == target + ': Deactivated successfully.':
            return 'Unit exited successfully', target, fields.get('INVOCATION_ID')
    return None


def build(data, captured):
    events = []
    gaps = []
    for child in data['investigations']:
        boot = child['selected_boot']['boot_id']
        raw, _, unsupported = entries(captured.get(boot, ''), boot)
        records, conflict = retained(child, (evidence_record(item) for item in raw))
        if unsupported or conflict:
            gaps.append('Conflicting or unreadable entries were excluded.')
        outcomes = [(row, result) for row in records if (result := outcome(row))]
        failed = {(unit, invocation) for _, (label, unit, invocation) in outcomes
                  if label in FAILED and unit and invocation}
        for row, (label, unit, invocation) in outcomes:
            key = unit, invocation
            mixed = key in failed and label in {COMPLETED, 'Unit exited successfully'}
            events.append({'result': label, 'unit': unit, 'invocation': invocation, 'mixed': mixed,
                           'reference': {k: v for k, v in row['reference'].items() if k != 'cursor'}})
    events.sort(key=lambda e: e['reference']['realtime_us'], reverse=True)
    if len(events) > LIMIT:
        gaps.append('Only the latest 24 outcomes by receipt time are listed.')
    coverage = data['query_coverage']
    if data['scope_limit_reached'] or any(name not in coverage or coverage[name]['state'] != 'available'
            or coverage[name]['record_limit_reached'] for name in ('tail', 'backup_events')):
        gaps.append('Journal coverage is incomplete. Earlier outcomes may be missing.')
    last = next((event for event in events if event['result'] == COMPLETED and not event['mixed']), None)
    failure = next((event for event in events if event['result'] in FAILED), None)
    return {'events': events[:LIMIT], 'last_reported_completion': last, 'last_failure': failure,
            'assessment': 'Review' if failure else 'Reported' if last else 'Unknown',
            'restore_verified': False, 'gaps': list(dict.fromkeys(gaps))}


def describe(event):
    if not event:
        return 'Unknown in this period'
    ref = event['reference']
    status = ' | Conflicting outcomes in this invocation. Check retries and wrapper exit status.' if event['mixed'] else ''
    return (f"{utc(ref['realtime_us'])} | {event['unit'] or 'rclone'} | {event['result']}"
            f" | boot {ref['boot_id'][:8]}" + status)


def detail(report):
    first = ('Check credentials and the next run of the affected job.' if report['last_failure']
             and report['last_failure']['result'] == AUTH else 'Compare the job log, destination and exit status.')
    return {'Last reported completion': describe(report['last_reported_completion']),
            'Last failure': describe(report['last_failure']),
            'First check': first + ' Confirm coverage of the affected mount and the last tested restore.',
            'Restore status': 'Unknown. An individual transfer, clean unit exit or file comparison cannot verify a restore.',
            'Selected journal': [describe(event) for event in report['events']] or ['No supported outcome retained.'],
            'Scope': ['Separate jobs may cover different data. The destination and contents are unverified.', *report['gaps']]}
