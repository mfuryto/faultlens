"""Bounded, read-only investigation of one literal system service and its journal."""
import json
import re

from .commands import CommandRunner, SERVICE_PROPERTIES, validate_service_unit
from . import journal
from .models import report

LIMITS = [
    'Current system-manager properties and accessible system journal within the selected scope; no elevation.',
    'At most 200 retained unit records, 262144 native output bytes and two seconds per command.',
    'The unit query includes manager messages about the unit; it is not an all-system log search.',
    'Properties and logs are sequential snapshots. Logs may describe earlier attempts, not the current invocation.',
    'A reported error explains a message, not its underlying cause, current impact or evidence authenticity.',
    'No restart, reset-failed, profile loading, configuration change or report saving is performed.',
]


def properties(text, unit):
    if len(text.encode('utf-8'))>journal.MAX_BYTES: raise ValueError('Service property size limit')
    values={}
    for line in text.splitlines():
        key, separator, value=line.partition('=')
        if not separator or key not in SERVICE_PROPERTIES or key in values or len(value)>4096:
            raise ValueError('Unsupported service properties')
        values[key]=value
    if set(values)!=set(SERVICE_PROPERTIES) or values['Id']!=unit:
        raise ValueError('Incomplete or different service properties')
    for key in ('LoadState','ActiveState','SubState','Result'):
        if re.fullmatch(r'[a-z-]{0,64}',values[key]) is None: raise ValueError('Unsupported service state')
    for key in ('ExecMainCode','ExecMainStatus'):
        if re.fullmatch(r'[0-9]{1,10}',values[key]) is None: raise ValueError('Unsupported exit status')
    if values['InvocationID'] and re.fullmatch(r'[0-9a-f]{32}',values['InvocationID']) is None:
        raise ValueError('Unsupported invocation identity')
    return values


def records(text, unit, *, since_us=None, until_us=None, boot_id=None):
    if len(text.encode('utf-8'))>journal.MAX_BYTES: raise ValueError('Service journal size limit')
    boot_lines={}
    count=0
    first_line=None
    for line in text.splitlines():
        if not line.strip(): continue
        count+=1
        if count>201: raise ValueError('Service record count limit')
        item=json.loads(line,object_pairs_hook=journal.unique_object,parse_constant=journal.reject_constant)
        journal.bounded_structure(item)
        if not isinstance(item,dict) or not any(item.get(key)==unit for key in
                journal.SYSTEMD_UNIT_FIELDS):
            raise ValueError('Journal record belongs to another service')
        boot=item.get('_BOOT_ID')
        if not isinstance(boot,str) or not journal.BOOT_ID.fullmatch(boot):
            raise ValueError('Invalid service journal boot identity')
        if boot_id is not None and boot!=boot_id:
            raise ValueError('Service journal record outside selected boot')
        if since_us is None and boot_lines and boot not in boot_lines:
            raise ValueError('Unexpected service journal boot')
        if count==1: first_line=(boot,line)
        boot_lines.setdefault(boot,[]).append(line)
    groups=[]
    cursors=set()
    unsupported=0
    for boot,lines in boot_lines.items():
        entries,_,missing=journal.entries('\n'.join(lines),boot)
        for entry in entries:
            if entry.cursor is None:
                continue
            if entry.cursor in cursors:
                raise ValueError('Duplicate service journal cursor')
            cursors.add(entry.cursor)
        unsupported+=missing
        if since_us is not None:
            if any(not since_us<=item.realtime_us<=until_us for item in entries):
                raise ValueError('Service journal record outside selected period')
            # journalctl returns one extra record at the start of the native tail.
            # Remove it after validation, before ordering records for display.
            if count>200 and boot==first_line[0]:
                sentinel,=journal.entries(first_line[1],boot)[0]
                entries.remove(sentinel)
        if entries: groups.append(entries)
    # Wall time helps place separate boots. Within each boot only monotonic
    # timestamps determine order, with native input order retained for ties.
    groups.sort(key=lambda group:min(item.realtime_us for item in group))
    parsed=[item for group in groups for item in group]
    retained=[journal.evidence_record(entry) for entry in parsed[-200:]]
    for record in retained:
        record.setdefault('unit_metadata',{})
    return retained,count>200,unsupported


def explain(unit, retained):
    """Small explicit message rules; every interpretation keeps its original index."""
    result=[]
    for index,record in enumerate(retained):
        message=record['message']
        if not record['analysis_text_available']: continue
        title=meaning=next_step=None
        if unit=='apparmor.service' and record['metadata']['comm'] in {'apparmor.systemd','apparmor.system','apparmor_parser'}:
            match=re.search(r"AppArmor parser error[^\n]*? in profile ([^\n]{1,512}?) at line ([0-9]{1,8}): Could not open '([^'\n]{1,512})'",message)
            if match:
                title='AppArmor could not open a profile include'
                meaning=('The parser reported that '+match[1]+' at line '+match[2]+' could not open '+match[3]+
                         '. This can prevent that profile from loading. The log does not distinguish a missing file from access or packaging problems, or prove that all AppArmor protection is off.')
                next_step='Check the reported include and profile against the installed package and intended local policy. Do not create an empty include or disable AppArmor merely to clear the error. Review current loaded profiles with aa-status using existing access.'
            elif re.search(r': Illegal number: [^\n]{1,80}$',message):
                title='AppArmor loader reported an invalid number'
                meaning='The loader reported a numeric operation with nonnumeric input. The configuration key and connection to other profile errors are not established.'
                next_step='Review the matching loader script/package version and its configuration. Keep this report separate from any parser/include error until their relationship is demonstrated.'
        if title is None:
            for signature,label,description,action in (
                ('No space left on device','Service message mentions no space available','A retained message contains No space left on device. Blocks, inodes, quotas or another resource may be involved; current capacity is not established.','Review filesystem capacity, inode and quota evidence for the reported destination before changing or deleting files.'),
                ('Permission denied','Service message mentions permission denied','A retained message contains Permission denied. Ownership, permissions, security policy and the exact operation need inspection; no cause is inferred.','Inspect the named operation and related messages with existing access before changing permissions or security policy.'),
                ('Address already in use','Service message mentions an address in use','A retained message contains Address already in use. The owning process and current endpoint state are not established.','Compare the recorded endpoint and service configuration with the current local socket snapshot before changing or stopping anything.'),
                ('No such file or directory','Service message mentions a missing path','The message contains No such file or directory. The missing component could be an executable, interpreter, directory or other dependency; the affected path and execution context need inspection.','Read the named operation and surrounding logs. Compare the intended package, paths and service environment before creating files or changing the unit.'),
                ('Read-only file system','Service message mentions a read-only filesystem','The message contains Read-only file system. A mount, filesystem fault, service sandbox or intended policy may be involved; the current mount state and cause are unverified.','Review the named destination, filesystem messages and service restrictions for the same period before changing mounts or policy.'),
                ('Connection refused','Service message mentions a refused connection','The message contains Connection refused. The reported endpoint and operation need context; an absent listener or rejection is possible, not a verified root cause.','Read the reported endpoint and surrounding logs, then compare the relevant listener/service and network context. Current sockets cannot prove earlier reachability.'),
            ):
                if signature in message: title,meaning,next_step=label,description,action;break
        fields=record.get('unit_metadata',{})
        manager=record['metadata'].get('pid')=='1' and record['metadata'].get('comm')=='systemd' and record['metadata'].get('uid')=='0'
        if title is None and manager and fields.get('UNIT')==unit and fields.get('JOB_RESULT')=='dependency':
            title='Manager reported a dependency failure'
            meaning='The manager recorded a dependency job result for this service. The failed dependency and its underlying cause are not identified by this result alone.'
            next_step='Investigate the same period for prerequisite-unit failures. Review each reported dependency before attempting to start this service again.'
        if title:
            result.append({'title':title,'meaning':meaning,'next_step':next_step,'record_index':index,
                           'reference':record['reference']})
    return result


def collect(unit, runner=None, *, since_us=None, until_us=None, boot_id=None):
    validate_service_unit(unit)
    journal.validate_window(since_us,until_us)
    if (since_us is None)!=(until_us is None):
        raise ValueError('Service period requires both time boundaries')
    if boot_id is not None and (not isinstance(boot_id,str) or not journal.BOOT_ID.fullmatch(boot_id)):
        raise ValueError('Invalid service journal boot filter')
    period={} if since_us is None else dict(since_us=since_us,until_us=until_us)
    if boot_id is not None: period['boot_id']=boot_id
    runner=runner or CommandRunner()
    data=report('service',[])
    data.update(unit=unit,state='unavailable',root_cause='Unknown',limitations=list(LIMITS))
    data['journal_scope']=period or {'window':'current_boot'}
    for key,read,parse in (
        ('status',runner.read_service_properties,properties),
        ('journal',runner.read_service_journal,records),
    ):
        options=period if key=='journal' else {}
        result=read(unit,**options)
        source={'state':'unavailable','command_state':result.state,'returncode':result.returncode,
                'reason':'command_unsuccessful','properties':{}} if key=='status' else {
                'state':'unavailable','command_state':result.state,'returncode':result.returncode,
                'reason':'command_unsuccessful','records':[],'record_limit_reached':False,'unsupported_messages':0}
        denied=any(phrase in result.stderr.lower() for phrase in ('permission denied','insufficient permissions'))
        if denied and (result.returncode or (key=='journal' and not result.stdout.strip())):
            source['command_state']='permission_denied'
        elif result.state=='completed' and result.returncode==0:
            try:
                parsed=parse(result.stdout,unit,**options)
                if key=='status':source['properties']=parsed
                else:source.update(zip(('records','record_limit_reached','unsupported_messages'),parsed))
                source.update(state='available',reason=None)
            except (ValueError,TypeError,UnicodeError,RecursionError): source['reason']='unsupported_or_over_limit_output'
        data[key]=source
    data['journal_records']=data['journal']['records']
    data['explanations']=explain(unit,data['journal_records'])
    from .service_diagnostics import assessment,problem_rows
    data['assessment']=assessment(data['status'])
    scoped_rows=problem_rows(data)
    data['invocation_summary']={label:sum(row['invocation']==label for row in scoped_rows) for label in
        ('Same reported invocation ID','Different reported invocation ID','Unverified invocation')}
    available=sum(data[key]['state']=='available' for key in ('status','journal'))
    data['state']='available' if available==2 else 'partial' if available else 'unavailable'
    return data


def source_failure(source):
    if source['reason']=='unsupported_or_over_limit_output':
        return 'source output could not be validated.'
    messages={
        'missing':'required command is unavailable.',
        'timeout':'source query timed out.',
        'output_limit':'source query exceeded the output limit.',
        'permission_denied':'permission denied.',
    }
    if source['command_state'] in messages:
        return messages[source['command_state']]
    if source['returncode'] is not None:
        return f"source command exited with status {source['returncode']}."
    return 'source could not be read.'


def view(data):
    from .service_diagnostics import termination
    status=data['status']; logs=data['journal']; values=status['properties']
    if status['state']!='available': observed='Current service status (systemctl): '+source_failure(status)
    elif values['LoadState']=='not-found': observed='The system manager reports that the unit was not found.'
    else:
        observed='System manager: '+values['ActiveState']+'/'+values['SubState']+'; result '+(values['Result'] or 'unspecified')+'.'
        if values['Result']=='exit-code':
            observed+=' The manager reports an unsuccessful service execution step.'
            if values['ExecMainCode']=='1' and values['ExecMainStatus']!='0':
                observed+=' Last reported main-process exit status: '+values['ExecMainStatus']+'.'
    scope=data.get('journal_scope',{})
    from .investigation import utc
    window='Selected boot' if scope.get('boot_id') else 'Current boot'
    if 'since_us' in scope:
        window=utc(scope['since_us'])+' through '+utc(scope['until_us'])+' (inclusive)'
    if scope.get('boot_id'): window+=' | Boot '+scope['boot_id']
    if logs['state']!='available': coverage='Service logs unavailable (journalctl): '+source_failure(logs)
    elif not logs['records']: coverage='No retained service records returned. Access and completeness are unverified; this does not rule out a failure.'
    else: coverage=str(len(logs['records']))+' retained unit records. Complete history and invocation association are unverified.'
    if 'since_us' in scope and logs['records']:
        coverage+=' Records are grouped by boot and ordered by monotonic time within each boot. Order between boots is approximate.'
        references=[row['reference'] for row in logs['records']]
        neighbors=[(a,b) for a,b in zip(references,references[1:]) if a['boot_id']==b['boot_id']]
        if any(a['monotonic_us']==b['monotonic_us'] for a,b in neighbors):
            coverage+=' Equal monotonic timestamps keep source order.'
        if any(a['realtime_us']>b['realtime_us'] and a['monotonic_us']<b['monotonic_us'] for a,b in neighbors):
            coverage+=' Receipt clock moved backward within a boot. Display follows monotonic order.'
    if logs['record_limit_reached']: coverage+=' Earlier records were omitted by the 200-record cap.'
    detail={'Observed':observed,'Description (not an error message)':values.get('Description','Unavailable'),
            'Main-process report':termination(status),
            'Last manager state change (UTC)':values.get('StateChangeTimestamp') or 'Not reported',
            'Journal scope':window,'Journal coverage':coverage,
            'What it means':data['assessment']['meaning'],
            'Next investigation':data['assessment']['next_steps'],
            'Log invocation context':'; '.join(str(count)+' '+label for label,count in data['invocation_summary'].items())+'. Older attempts are not automatically the current failure.'}
    for index,item in enumerate(data['explanations'][:20],1):
        record=data['journal_records'][item['record_index']]
        detail['Report '+str(index)+': '+item['title']]=[
            'Recorded UTC: '+utc(record['reference']['realtime_us']),
            'Message: '+str(record['message']),'Meaning: '+item['meaning'],'Next: '+item['next_step']]
    if len(data['explanations'])>20: detail['Additional reports']='More reports remain in records/original fields; only 20 explanations are shown here.'
    if not data['explanations']:
        detail['Message interpretation']='No supported specific error interpretation is available. This is not a no-error result; read the original records.'
    detail['What you can do']=['Read the explained reports and retained records. Unclassified messages remain available for investigation.',
        'If logs are unavailable, check existing system-journal access and retention. Faultlens never elevates or grants access.']
    detail['Evidence limits']=data['limitations']
    return detail


def render(data,out,*,details=False):
    from .presentation import line
    print('Faultlens - Service investigation (read-only): '+data['unit'],file=out)
    for key,value in view(data).items():
        line(out,key+':')
        for text in value if isinstance(value,list) else [value]: line(out,text,'  ')
    from .investigation import utc
    line(out,'Retained service log messages:')
    for record in data['journal_records']:
        line(out,utc(record['reference']['realtime_us'])+' | '+record['metadata']['comm']+' | '+str(record['message']),'  ')
    if details: line(out,'Technical source details: '+json.dumps(data,ensure_ascii=True))
