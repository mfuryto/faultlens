"""Cancellable bounded CLI collection for the terminal workspace; no shell or elevation."""
import asyncio
import json
import os
from pathlib import Path
import signal
import sys

MAX_OUTPUT=8*1024*1024


class CollectionError(ValueError):
    """A collection failure with a safe operator-facing explanation."""


def failure_message(source, error):
    if isinstance(error,CollectionError):
        reason=str(error)
    elif isinstance(error,PermissionError):
        reason='permission denied while starting the collector'
    elif isinstance(error,TimeoutError):
        reason='collection timed out'
    elif isinstance(error,FileNotFoundError):
        reason='collector executable could not be found'
    elif isinstance(error,OSError):
        reason='collector could not be started'
    elif isinstance(error,ValueError):
        reason='collection options or report could not be validated'
    else:
        reason='collection failed unexpectedly'
    return f'{source} unavailable: {reason}. Press r to retry.'


def arguments(page,settings):
    commands=('status','health','network','security','incidents','diagnose')
    if type(page) is not int or not 0<=page<len(commands): raise ValueError('Not a source page')
    args=[commands[page],'--json']
    if page==5 and settings.investigation_mode:
        args=['investigate','--json','--mode',settings.investigation_mode]
    if page in {2,3} or page==5 and settings.investigation_mode=='now':args+=['--network-context']
    if page in {0,1,2,3}: args+=['--sample-seconds',str(settings.sample_seconds)]
    if page==1 and settings.preservation: args+=['--history']
    if page in {2,3} and settings.sockets: args+=['--sockets']
    if page in {4,5} and settings.system_journal: args+=['--system-journal']
    if page==4:
        args+=['--boot-count',str(settings.boot_count)]
        if settings.include_current: args+=['--include-current']
    if page==5:
        if not settings.investigation_mode and not settings.boot_selector: raise ValueError('Technical reader requires a boot selector')
        if settings.boot_selector:
            args+=['--boot-id' if len(settings.boot_selector)==32 else '--boot',settings.boot_selector]
        if not settings.investigation_mode: args+=['--show-evidence']
        else: args+=['--sample-seconds',str(settings.sample_seconds)]
        if settings.investigation_mode=='now' and settings.sockets: args+=['--sockets']
        if settings.investigation_mode and not settings.search_events: args+=['--no-search-events']
        for key,flag in (('search_events','--search-events'),('search_ssh','--search-ssh'),
                         ('search_firewall','--search-firewall'),('pstore','--pstore'),('pstore_archive','--pstore-archive')):
            if getattr(settings,key): args.append(flag)
        if settings.atop_date:
            args+=['--atop-date',settings.atop_date]
            if settings.atop_extended: args+=['--atop-extended']
        if settings.sysstat_history and settings.investigation_mode:
            args.append('--sysstat-history')
        for key,flag in (('since_us','--since-us'),('until_us','--until-us')):
            if getattr(settings,key) and (not settings.investigation_mode or settings.investigation_mode=='period'): args+=[flag,getattr(settings,key)]
    return args


async def stop(process):
    if process.returncode is not None: return
    try: os.killpg(process.pid,signal.SIGINT)
    except ProcessLookupError: return
    try: await asyncio.wait_for(process.wait(),2)
    except asyncio.TimeoutError:
        try: os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        await process.wait()


async def bounded_read(stream,limit):
    data=bytearray()
    while True:
        chunk=await stream.read(min(65536,limit-len(data)+1))
        if not chunk: return bytes(data)
        data.extend(chunk)
        if len(data)>limit: raise CollectionError('collection exceeded the output limit')


async def collect(page,settings):
    return await collect_arguments(arguments(page,settings))


async def collect_service(unit, *, since_us=None, until_us=None, boot_id=None):
    from .commands import validate_service_unit
    from .journal import BOOT_ID,validate_window
    validate_window(since_us,until_us)
    if (since_us is None)!=(until_us is None):
        raise ValueError('Service period requires both time boundaries')
    args=['service','--unit',validate_service_unit(unit),'--json']
    if boot_id is not None:
        if not isinstance(boot_id,str) or not BOOT_ID.fullmatch(boot_id):
            raise ValueError('Invalid service journal boot filter')
        args+=['--boot-id',boot_id]
    if since_us is not None:
        args+=['--since-us',str(since_us),'--until-us',str(until_us)]
    return await collect_arguments(args)


async def collect_ssh(*,window='boot',since_us=None,until_us=None,system_journal=False):
    from .journal import validate_window
    validate_window(since_us,until_us)
    if window not in {'boot','hour','day','period'} or type(system_journal) is not bool:raise ValueError('Invalid SSH options')
    args=['ssh','--window',window,'--json']
    if system_journal:args.append('--system-journal')
    for flag,value in (('--since-us',since_us),('--until-us',until_us)):
        if value is not None:args += [flag,str(value)]
    return await collect_arguments(args)


async def collect_firewall(*,window='day',since_us=None,until_us=None,system_journal=False):
    from .journal import validate_window
    validate_window(since_us,until_us)
    if window not in {'boot','hour','day','period'} or type(system_journal) is not bool:raise ValueError('Invalid firewall options')
    args=['firewall','--window',window,'--json']
    if system_journal:args.append('--system-journal')
    for flag,value in (('--since-us',since_us),('--until-us',until_us)):
        if value is not None:args += [flag,str(value)]
    return await collect_arguments(args)


async def collect_ports():
    return await collect_arguments(['ports','--json'])


async def collect_device_health(selector, mount_id):
    from .device_health import validate_selector

    return await collect_arguments(['device-health', '--device', validate_selector(selector),
                                    '--mount-id', str(mount_id), '--json'])


async def collect_disk_health(binding):
    from .disk_inventory import validate_binding

    evidence = json.dumps(validate_binding(binding), separators=(',', ':'))
    return await collect_arguments(['device-health', '--disk-evidence', evidence, '--json'])


async def checked_disk_health(binding):
    """Keep a failed or mismatched read local to its selected inventory row."""
    from .device_health import detail, unavailable

    try:
        async with asyncio.timeout(10):
            report = await collect_disk_health(binding)
        if report['state'] not in {'reported_pass', 'warning', 'unknown', 'unavailable', 'skipped'}:
            raise ValueError('Unexpected health state')
        identity = report['device'], report['protocol']
        if identity != (binding['name'], binding['protocol']) and not (
                report['state'] == 'unavailable' and identity == (None, None)):
            return unavailable('Disk identity mismatch. Refresh Storage before retrying.')
        if (not isinstance(report['reason'], str) or not report['reason']
                or not isinstance(report['limit'], str) or type(report['checked_at_us']) is not int
                or not isinstance(report['warnings'], list)
                or not all(isinstance(item, str) for item in report['warnings'])
                or not isinstance(report['metrics'], dict)
                or not all(type(value) is int for value in report['metrics'].values())
                or report['state'] != 'warning' and report['warnings']
                or report['state'] in {'unavailable', 'skipped'} and report['metrics']):
            raise ValueError('Invalid health evidence')
        detail(report)  # Validate the fields and measurement names used in disk details.
        return report
    except TimeoutError:
        return unavailable('Disk health read timed out. Retry this disk separately.')
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return unavailable('The selected disk or health report could not be verified. Refresh Storage.')


async def collect_raid_member_health(binding):
    from .raid_member_health import validate

    evidence = json.dumps(validate(binding), separators=(',', ':'))
    return await collect_arguments(['device-health', '--raid-member-evidence', evidence, '--json'])


async def collect_current_raid_member_health(array, member):
    from .raid_member_health import current_binding

    binding = await asyncio.to_thread(current_binding, array, member)
    return await collect_raid_member_health(binding)


async def collect_raid_metadata(array, candidate=None):
    from .raid_metadata import validate_name

    args = ['raid-metadata', '--array', validate_name(array), '--json']
    if candidate:
        args += ['--candidate', validate_name(candidate)]
    return await collect_arguments(args)


async def collect_raid_progress(array):
    from .raid_metadata import validate_name

    return await collect_arguments(['raid-progress', '--array', validate_name(array), '--json'])


async def collect_resolver_context(target, replica=None, invocation=None):
    args = ['resolver-context', '--json']
    if target is not None:
        args += ['--target', target]
    if replica:
        args += ['--replica-evidence', ':'.join(map(str, replica))]
        if invocation is not None:
            args += ['--compose-invocation-evidence', invocation]
    value = await collect_arguments(args)
    return value['resolver_context']


async def collect_arguments(args):
    root=Path(__file__).resolve().parents[1]
    launcher=root/'bin'/'faultlens'
    isolation=['-I','-B']+(['-S'] if root==Path('/usr/share/faultlens') else [])
    process=await asyncio.create_subprocess_exec(sys.executable,*isolation,str(launcher),*args,
        stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
        cwd='/',start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','LANG':'C',
                                         'PYTHONDONTWRITEBYTECODE':'1','NO_COLOR':'1'})
    tasks=[asyncio.create_task(bounded_read(process.stdout,MAX_OUTPUT)),
           asyncio.create_task(bounded_read(process.stderr,131072))]
    try:
        async with asyncio.timeout(60):
            output,_=await asyncio.gather(*tasks)
            code=await process.wait()
        if code!=0: raise CollectionError(f'collector exited with status {code}')
        value=json.loads(output.decode('utf-8'),parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Nonfinite output')))
        if not isinstance(value,dict) or value.get('schema_version')!=1 or value.get('command')!=args[0]:
            raise CollectionError('collector returned an invalid report')
        return value
    finally:
        # Let native command finally blocks clean up their child groups before force.
        await stop(process)
        for task in tasks:
            if not task.done(): task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
