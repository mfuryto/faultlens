"""Shared parsing and scope selection for optional systemd recorders."""
import re

PROPERTIES = {'Id', 'LoadState', 'ActiveState', 'UnitFileState', 'Result', 'ExecMainStartTimestampMonotonic'}
UNIT_STATES = {'active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance', 'refreshing'}


def unit_properties(result, expected):
    if result.state != 'completed' or result.returncode not in {0, 1, 4} or len(result.stdout) > 4096:
        return {}
    units = {}
    for block in re.split(r'\n\s*\n', result.stdout.strip()):
        fields = {}
        for line in block.splitlines():
            key, separator, value = line.partition('=')
            if not separator or key not in PROPERTIES or key in fields or not re.fullmatch(r'[A-Za-z0-9_.-]{0,64}', value):
                return {}
            fields[key] = value
        identity = fields.get('Id')
        if identity not in expected or identity in units or fields.get('ActiveState') not in UNIT_STATES:
            return {}
        units[identity] = fields
    return units


def unit_state(unit):
    active, load, setting = (unit.get(key) for key in ('ActiveState', 'LoadState', 'UnitFileState'))
    if load == 'not-found':
        state = 'Not installed'
    elif load == 'masked' or setting in {'masked', 'masked-runtime'}:
        state = 'Masked'
    elif load != 'loaded':
        state = 'Unavailable'
    elif active == 'active':
        state = 'Active'
    elif active == 'failed':
        state = 'Failed'
    elif active == 'inactive' and setting in {'disabled', 'enabled', 'enabled-runtime'}:
        state = 'Disabled' if setting == 'disabled' else 'Enabled, inactive'
    else:
        state = active.capitalize()
    result = {'state': state}
    if setting:
        result['unit_file_state'] = setting
    return result


def service_last_run(service):
    if service.get('LoadState') != 'loaded':
        return None
    if service['ActiveState'] in {'active', 'activating', 'deactivating'}:
        return 'In progress'
    if service.get('Result') not in {None, '', 'success'}:
        return f"Failed ({service['Result']})"
    if service.get('Result') == 'success' and re.fullmatch(r'[1-9][0-9]{0,19}',
                                                          service.get('ExecMainStartTimestampMonotonic', '')):
        return 'Succeeded'
    return None


def selected_window(report):
    window = report['requested_window']
    since, until = (window[key] for key in ('since_realtime_us', 'until_realtime_us'))
    if since is not None and until is not None:
        return since, until, 'Requested investigation period'
    journal = [row['reference']['realtime_us'] for child in report['investigations']
               for row in child['journal_records']]
    if journal:
        return min(journal), max(journal), 'Retained journal span in the selected boot'
    return None, None, 'No retained journal span for the selected boot'
