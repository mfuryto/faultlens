"""A fixed read-only command catalog with bounded output and execution time."""
from dataclasses import dataclass
from contextlib import contextmanager
from enum import Enum
from ipaddress import ip_address
import os
import re
from pathlib import Path
import selectors
import signal
import stat
import sys
from datetime import datetime, timezone
import subprocess
import time
import json
from urllib.parse import urlencode

from .journal import APPLICATION_FIELDS, CONTAINER_FIELDS, MANAGER_RELOAD_MESSAGES, MAX_REALTIME_US, PODMAN_EXECUTABLES, SYSTEMD_EVENT_IDS, SHUTDOWN_REQUEST, SYSTEMD_FIELDS, UNIT_OOM_KILL, validate_window
from .journal import SMARTD_EXECUTABLES

JOURNAL_OUTPUT_FIELDS = '--output-fields='+','.join((
    'MESSAGE','MESSAGE_ID','ERRNO','_TRANSPORT','_PID','_COMM','_UID','PRIORITY','_BOOT_ID','_KERNEL_DEVICE','_HOSTNAME','_SYSTEMD_CGROUP','_SYSTEMD_USER_UNIT',
    '_UDEV_SYSNAME','_UDEV_DEVLINK',*SYSTEMD_FIELDS,*CONTAINER_FIELDS,*APPLICATION_FIELDS,
))
DOCKER_NETWORK_EVENT_FORMAT = ('{"Type":{{json .Type}},"Action":{{json .Action}},'
                               '"ID":{{json .Actor.ID}},"Container":{{json (index .Actor.Attributes "container")}},'
                               '"TimeNano":{{.TimeNano}}}')
DOCKER_EVENT_LINE_LIMIT = 4096
DOCKER_NETWORK_EVENT_FILTERS = ('type=network', 'type=container', 'type=daemon', 'event=connect', 'event=disconnect',
                                'event=update', 'event=destroy', 'event=remove', 'event=start', 'event=stop',
                                'event=restart', 'event=die', 'event=reload')


class Command(Enum):
    LISTENERS4 = 'listeners4'
    LISTENERS6 = 'listeners6'
    REFERENCE_MEMORY = "reference_memory"
    REFERENCE_FILESYSTEM = "reference_filesystem"
    SYSTEM_STATE = "system_state"
    FAILED_SERVICES = "failed_services"
    JOURNAL_CONFIG = "journal_config"
    JOURNAL_BOOTS = "journal_boots"
    JOURNAL_SYSTEM_BOOTS = "journal_system_boots"
    JOURNAL_SERVICE = "journal_service"
    ATOP_SERVICE = "atop_service"
    SOCKETS = "sockets"
    SOCKET_OWNERS = "socket_owners"
    NETWORK_ADDRESSES = "network_addresses"
    NETWORK_ROUTES4 = "network_routes4"
    NETWORK_ROUTES6 = "network_routes6"
    NETWORK_RULES4 = "network_rules4"
    NETWORK_RULES6 = "network_rules6"
    NETWORK_LINK_DETAILS = "network_link_details"
    BRIDGE_PORTS = "bridge_ports"
    BRIDGE_VLANS = "bridge_vlans"
    BRIDGE_FDB = "bridge_fdb"
    NETWORK_NEIGHBORS4 = "network_neighbors4"
    NETWORK_NEIGHBORS6 = "network_neighbors6"
    NETWORK_PROXY4 = "network_proxy4"
    NETWORK_PROXY6 = "network_proxy6"
    LOGIN_SESSIONS = "login_sessions"
    LOGIN_SESSION_LIST = "login_session_list"
    LOGIN_SESSION_SERVICE = "login_session_service"
    NFT_RULESET = "nft_ruleset"
    IPTABLES_SAVE = "iptables_save"
    IP6TABLES_SAVE = "ip6tables_save"
    IPTABLES_VERSION = "iptables_version"
    IP6TABLES_VERSION = "ip6tables_version"
    FIREWALLD_POLICIES = "firewalld_policies"
    FIREWALLD_ACTIVE_POLICIES = "firewalld_active_policies"
    FIREWALLD_ACTIVE_ZONES = "firewalld_active_zones"
    FIREWALLD_DEFAULT_ZONE = "firewalld_default_zone"
    UFW_STATUS = "ufw_status"
    FAIL2BAN_STATUS = "fail2ban_status"


FIREWALLD_BUS = ('--system', '--auto-start=no', '--allow-interactive-authorization=no', 'call',
                 'org.fedoraproject.FirewallD1', '/org/fedoraproject/FirewallD1')

CATALOG = {
    Command.LISTENERS4: ('ss',('-H','-n','-O','-4','-l','-t','-u','-p')),
    Command.LISTENERS6: ('ss',('-H','-n','-O','-6','-l','-t','-u','-p')),
    Command.NFT_RULESET: ('nft',('-j','-n','-a','list','ruleset')),
    Command.IPTABLES_SAVE: ('iptables-save',('-c',)),
    Command.IP6TABLES_SAVE: ('ip6tables-save',('-c',)),
    Command.IPTABLES_VERSION: ('iptables',('--version',)),
    Command.IP6TABLES_VERSION: ('ip6tables',('--version',)),
    Command.FIREWALLD_POLICIES: ('busctl', (*FIREWALLD_BUS, 'org.fedoraproject.FirewallD1.policy', 'getPolicies')),
    Command.FIREWALLD_ACTIVE_POLICIES: ('busctl', (*FIREWALLD_BUS, 'org.fedoraproject.FirewallD1.policy', 'getActivePolicies')),
    Command.FIREWALLD_ACTIVE_ZONES: ('busctl', (*FIREWALLD_BUS, 'org.fedoraproject.FirewallD1.zone', 'getActiveZones')),
    Command.FIREWALLD_DEFAULT_ZONE: ('busctl', (*FIREWALLD_BUS, 'org.fedoraproject.FirewallD1', 'getDefaultZone')),
    Command.UFW_STATUS: ('ufw',('status','verbose')),
    Command.FAIL2BAN_STATUS: ('fail2ban-client',('status',)),
    Command.SOCKET_OWNERS: ("ss", ("-H", "-n", "-O", "-a", "-t", "-u", "-p")),
    Command.NETWORK_ADDRESSES: ("ip", ("-j", "address", "show")),
    Command.NETWORK_ROUTES4: ("ip", ("-j", "-4", "route", "show", "table", "all")),
    Command.NETWORK_ROUTES6: ("ip", ("-j", "-6", "route", "show", "table", "all")),
    Command.NETWORK_RULES4: ("ip", ("-j", "-4", "rule", "show")),
    Command.NETWORK_RULES6: ("ip", ("-j", "-6", "rule", "show")),
    Command.NETWORK_LINK_DETAILS: ("ip", ("-j", "-d", "link", "show")),
    Command.BRIDGE_PORTS: ("bridge", ("-j", "-d", "link", "show")),
    Command.BRIDGE_VLANS: ("bridge", ("-j", "vlan", "show")),
    Command.BRIDGE_FDB: ("bridge", ("-j", "-d", "fdb", "show")),
    Command.NETWORK_NEIGHBORS4: ("ip", ("-j", "-4", "neigh", "show")),
    Command.NETWORK_NEIGHBORS6: ("ip", ("-j", "-6", "neigh", "show")),
    Command.NETWORK_PROXY4: ("ip", ("-j", "-4", "neigh", "show", "proxy")),
    Command.NETWORK_PROXY6: ("ip", ("-j", "-6", "neigh", "show", "proxy")),
    Command.LOGIN_SESSIONS: ("who", ("--users",)),
    Command.LOGIN_SESSION_LIST: ("loginctl", ("list-sessions", "--no-legend", "--no-pager", "--no-ask-password")),
    Command.LOGIN_SESSION_SERVICE: ("systemctl", ("is-active", "systemd-logind.service", "--no-pager")),
    Command.FAILED_SERVICES: ("systemctl", ("list-units", "--state=failed", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", "--full")),
    Command.SOCKETS: ("ss", ("-H", "-n", "-O", "-a", "-t", "-u")),
    Command.REFERENCE_MEMORY: ("free", ("--bytes",)),
    Command.REFERENCE_FILESYSTEM: ("df", ("--block-size=1", "--output=size,used,avail,pcent", "/")),
    Command.SYSTEM_STATE: ("systemctl", ("is-system-running", "--no-pager")),
    Command.JOURNAL_CONFIG: ("systemd-analyze", ("cat-config", "systemd/journald.conf")),
    Command.JOURNAL_BOOTS: ("journalctl", ("--list-boots", "--no-pager", "--quiet")),
    Command.JOURNAL_SYSTEM_BOOTS: ("journalctl", ("--system", "--list-boots", "--no-pager", "--quiet")),
    Command.JOURNAL_SERVICE: ("systemctl", ("is-active", "systemd-journald.service", "--no-pager")),
    Command.ATOP_SERVICE: ("systemctl", ("is-active", "atop.service", "--no-pager")),
}
EVENT_FILTERS = {
    'backup_events': ('_COMM=rclone',),
    'kernel_warnings': ('--priority=warning', '_TRANSPORT=kernel'),
    'raid_events': (r'--grep=^(md/raid[0-9]*:.*: Disk failure on |md: (recovery of RAID array |resync of RAID array |(data-)?(check|repair) of RAID array |[^ ]+: (data-)?(check|repair) (done|interrupted)|[^ ]+ stopped\.)'
                    r'|ata[0-9.]+: (hard resetting link|soft resetting link|SATA link down|exception Emask)'
                    r'|usb [0-9.-]+: (reset |USB disconnect)|sd [0-9:]+: .*Sense Key : Medium Error|critical medium error, dev '
                    r'|(DMAR|AMD-Vi|iommu|IOMMU): .*(fault|FAULT|DMA .*error)'
                    r'|EXT4-fs (error |\([^ ]+\): (Remounting filesystem read-only|error count since last fsck|.*aborted journal))'
                    r'|Aborting journal on device |JBD2: (Error |Detected IO errors |I/O error )'
                    r'|(blk_update_request: )?I/O error, dev |Buffer I/O error on dev '
                    r'|nvme[0-9]+(n[0-9]+: .* @ LBA |: I/O .* timeout)|nvme nvme[0-9]+: I/O .* timeout'
                    r'|Device: [^,]+, (FAILED SMART|Failed SMART|[0-9]+ (Currently|Total|Offline)|ATA error count increased'
                    r'|Self-Test Log error count increased|new Self-Test Log error|Critical Warning'
                    r'|SMART/Health value: Media and Data Integrity Errors|[^,]+, S/N:|removed |reconnected |open\(\) of ))',
                    '_TRANSPORT=kernel', '+', '_COMM=smartd', '_UID=0',
                    *('_EXE='+path for path in SMARTD_EXECUTABLES)),
    'systemd_events': ('_PID=1', '_COMM=systemd',
                       *('MESSAGE_ID='+value for value in (*SYSTEMD_EVENT_IDS,SHUTDOWN_REQUEST,UNIT_OOM_KILL)),
                       '+', '_PID=1', '_COMM=systemd', '_UID=0',
                       *('MESSAGE='+message for message in MANAGER_RELOAD_MESSAGES)),
    'resolver_events': ('_SYSTEMD_UNIT=systemd-resolved.service', '+', '_PID=1', '_UID=0', '_COMM=systemd',
                        'UNIT=systemd-resolved.service'),
    'docker_dns_events': (r'--grep=\[resolver\] failed to query external DNS server',
                          '_SYSTEMD_UNIT=docker.service', '_COMM=dockerd', '_UID=0', '_TRANSPORT=stdout'),
    'docker_lifecycle_journal': (r'--grep=^FAULTLENS_DOCKER_EVENT ', '_TRANSPORT=stdout',
                                 '_SYSTEMD_USER_UNIT=faultlens-docker-event-journal.service'),
    'podman_events': ('_TRANSPORT=journal', '_COMM=podman', 'SYSLOG_IDENTIFIER=podman',
                      *('_EXE='+path for path in PODMAN_EXECUTABLES), 'PODMAN_TYPE=container',
                      'PODMAN_EVENT=start', 'PODMAN_EVENT=stop', 'PODMAN_EVENT=restart', 'PODMAN_EVENT=died'),
    'ssh_events': ('_UID=0', '_TRANSPORT=syslog', '_COMM=sshd', '_COMM=sshd-session', '_COMM=sshd-auth'),
    'firewall_events': ('_TRANSPORT=kernel',),
}
TOOLS = ("free", "df", "systemctl", "journalctl", "systemd-analyze", "atop", "ss", "who", "loginctl", "ip", "bridge", "busctl", "git", "docker",
         'nft','iptables-save','ip6tables-save','iptables','ip6tables','ufw','fail2ban-client','bpftrace','systemd-run','sadf','smartctl','mdadm','curl')
TOOL_PURPOSES = {
    'mdadm': 'Optional: explicitly read Linux software RAID metadata.',
    **{name:'Optional: inspect existing local firewall/Fail2ban state with firewall; no changes or probes.'
       for name in ('nft','iptables-save','ip6tables-save','iptables','ip6tables','ufw','fail2ban-client')},
    "busctl": "Optional: read existing Firewalld zone context with D-Bus activation disabled.",
    "bridge": "Optional: read local bridge ports, VLAN membership and forwarding entries for firewall simulation.",
    "docker": "Optional: read recent container lifecycle events from the local Docker engine in Investigate.",
    "curl": "Optional: read container metadata over a fixed local Docker or Podman Unix socket in Investigate.",
    "git": "Optional: read tracked paths from existing local etckeeper Git history in Investigate.",
    "ip": "Optional: read numeric local addresses/link state and route tables in network context; no route lookup/probe or configuration write.",
    "loginctl": "Optional: inspect existing local logind sessions in System/status; never starts or controls sessions/services.",
    "who": "Optional: reported terminal login sessions in System/status; no DNS lookup or session control.",
    "ss": "Optional: numeric current TCP/UDP endpoints with --sockets, plus permitted reported owners with --network-context.",
    "bpftrace": "Optional: explicitly requested local HTTP socket tracing with existing permissions.",
    "systemd-run": "Optional: temporary loopback fixtures for explicit verify-http-trace.",
    "free": "Optional: memory comparison in scripts/validate_local.py; status reads procfs directly.",
    "df": "Optional: filesystem comparison in scripts/validate_local.py; status uses statvfs directly.",
    "systemctl": "Feature dependency: service observations in status/check; other observations remain available without it.",
    "journalctl": "Feature dependency: visible boot history and journal incident analysis.",
    "systemd-analyze": "Optional: explicit journald configuration in check --history; uses cat-config; availability and output compatibility are checked at collection time.",
    "atop": "Optional: replay only when diagnose --atop-date is requested; historical samples require existing recordings.",
    "sadf": "Optional: replay existing Sysstat recordings with investigate --sysstat-history.",
    "smartctl": "Optional: explicitly requested health data from one native disk.",
}
DIRECTORIES = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
ENVIRONMENT = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LANG": "C", "LC_ALL": "C",
               "SYSTEMD_PAGER": "", "PAGER": "", "SYSTEMD_COLORS": "0"}
SERVICE_PROPERTIES = ('Id', 'Description', 'LoadState', 'ActiveState', 'SubState',
                      'Result', 'ExecMainCode', 'ExecMainStatus', 'StateChangeTimestamp',
                      'InvocationID', 'FragmentPath')
HTTP_SERVICE_PROPERTIES = ('Id', 'ActiveState', 'ControlGroup', 'MainPID', 'InvocationID',
                           'InactiveExitTimestampMonotonic', 'ExecMainStartTimestampMonotonic')
CONTAINER_UNIT_PROPERTIES = ('Id', 'LoadState', 'ActiveState', 'InvocationID', 'NeedDaemonReload',
                             'FragmentPath', 'SourcePath', 'WorkingDirectory', 'User', 'MainPID',
                             'InactiveExitTimestampMonotonic', 'RootDirectory', 'RootImage')
HTTP_WORKER_JOURNAL_ROWS = 32
HTTP_PROBE_JOURNAL_ROWS = 8
HTTP_PROBE_FIELD = 'FAULTLENS_HTTP_PROBE_ID'
HTTP_WRITTEN_FIELD = 'FAULTLENS_HTTP_RESPONSE_WRITTEN'
HTTP_SOCKET_FIELD = 'FAULTLENS_HTTP_SOCKET_INODE'


def validate_service_unit(unit):
    """One literal service name; no options, paths, globs or shell interpretation."""
    atom = r'(?:[A-Za-z0-9_]|\\x[0-9a-fA-F]{2})'
    tail = r'(?:[A-Za-z0-9:_.@-]|\\x[0-9a-fA-F]{2})*'
    if not isinstance(unit, str) or len(unit)>255 or re.fullmatch(atom+tail+r'\.service',unit) is None:
        raise ValueError('Use one literal system service name ending in .service')
    return unit


@dataclass(frozen=True)
class Result:
    state: str
    stdout: str = ""
    returncode: int | None = None
    stderr: str = ''


def trusted_tool(name: str) -> str | None:
    if name not in TOOLS:
        raise ValueError("Tool is not in the read-only catalog")
    for directory in DIRECTORIES:
        try:
            path = (Path(directory) / name).resolve(strict=True)
            # Reject executables or ancestors writable by non-root users.
            for component in (path, *path.parents):
                metadata = component.stat()
                if metadata.st_uid != 0 or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    raise ValueError("Untrusted executable location")
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
        except (OSError, ValueError, RuntimeError):
            continue
    return None


def _capture(argv: list[str], timeout: float = 2.0, limit: int = 262144, pass_fds=(), end_when=None, graceful=False, utc=False, invocation_name=None, git_readonly=False, user_runtime=False) -> Result:
    """Drain both pipes without communicate's unbounded in-memory buffering."""
    if invocation_name is not None and (not isinstance(invocation_name,str) or invocation_name not in {'iptables','ip6tables','iptables-save','ip6tables-save'}):raise ValueError('Invalid invocation name')
    options={'executable':argv[0]} if invocation_name is not None else {}
    environment = dict(ENVIRONMENT)
    if utc:
        environment['TZ'] = 'UTC'
    if user_runtime:
        environment['XDG_RUNTIME_DIR'] = f'/run/user/{os.geteuid()}'
    if git_readonly:
        environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                           GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0',
                           GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='')
    process = subprocess.Popen([invocation_name,*argv[1:]] if invocation_name else argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, shell=False, env=environment,
                               cwd="/", start_new_session=True, pass_fds=pass_fds,**options)
    output = bytearray()
    errors = bytearray()
    total = 0
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for stream in (process.stdout, process.stderr):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map() or process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return Result("timeout")
                for key, _ in selector.select(min(remaining, 0.05)):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > limit:
                        return Result("output_limit")
                    if key.fileobj is process.stdout:
                        output.extend(chunk)
                        if end_when is not None:
                            boundary = end_when(output)
                            if boundary is not None:
                                return Result("window_complete", output[:boundary].decode("utf-8", errors="strict"))
                    else:errors.extend(chunk)
            return Result("completed", output.decode("utf-8", errors="strict"), process.returncode,errors.decode('utf-8',errors='backslashreplace'))
    finally:
        # Give nested acceptance workers a chance to clean their own isolated children.
        if graceful and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGINT)
                process.wait(timeout=1)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
        # Also kill descendants retaining pipes after the direct child exits.
        try:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=1)
        finally:
            process.stdout.close()
            process.stderr.close()


class CommandRunner:
    def read_docker_recorder_state(self):
        return self._read_user_recorder_state('faultlens-docker-network.timer', 'faultlens-docker-network.service',
                                              'faultlens-docker-network-watch.service')

    def read_disk_recorder_state(self):
        return self._read_user_recorder_state('faultlens-disk-health.timer', 'faultlens-disk-health.service')

    def read_raid_recorder_state(self):
        return self._read_user_recorder_state('faultlens-raid-identity.timer', 'faultlens-raid-identity.service')

    def _read_user_recorder_state(self, *units):
        executable = trusted_tool('systemctl')
        if executable is None:
            return Result('missing')
        runtime = Path(f'/run/user/{os.geteuid()}')
        try:
            metadata = runtime.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
                return Result('unavailable')
            return _capture([executable, '--user', '--no-pager', '--no-ask-password', 'show', '--all',
                             '--property=Id,LoadState,ActiveState,UnitFileState,Result,ExecMainStartTimestampMonotonic',
                             *units],
                            timeout=0.6, limit=4096, user_runtime=True)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_device_health(self, device) -> Result:
        from .device_health import pin_device

        executable = trusted_tool('smartctl')
        if executable is None:
            return Result('missing')
        descriptor = None
        try:
            descriptor = pin_device(device)
            standby = ['-n', 'standby,3,5'] if device.protocol == 'ata' else []
            return _capture([executable, '-j', '-d', device.protocol, *standby, '-H', '-A',
                             f'/proc/self/fd/{descriptor}'], timeout=4, limit=65536, pass_fds=(descriptor,))
        except PermissionError:
            return Result('permission_denied')
        except ValueError:
            return Result('device_changed')
        except (OSError, subprocess.SubprocessError):
            return Result('unavailable')
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def read_raid_metadata(self, name, device, *, detail=False) -> Result:
        from .device_health import DEVICE_ID, pin_block
        from .raid_metadata import validate_name

        validate_name(name)
        if type(detail) is not bool or not DEVICE_ID.fullmatch(device):
            raise ValueError('Invalid RAID metadata target.')
        executable = trusted_tool('mdadm')
        if executable is None:
            return Result('missing')
        number = tuple(map(int, device.split(':')))
        descriptor = None
        try:
            descriptor = pin_block(name, number)
            mode = ['--detail', '--export'] if detail else ['--examine']
            return _capture([executable, *mode, '--config=none', f'/proc/self/fd/{descriptor}'],
                            timeout=1.0, limit=32768, pass_fds=(descriptor,))
        except PermissionError:
            return Result('permission_denied')
        except ValueError:
            return Result('device_changed')
        except (OSError, subprocess.SubprocessError):
            return Result('unavailable')
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def read_proxy_settings(self, interfaces):
        """Read a fixed set of bounded per-link and global network sysctls."""
        import json

        from .linux import LinuxSources

        if (not isinstance(interfaces, (list, tuple)) or len(interfaces) > 64
                or any(not isinstance(name, str) or name in ('.', '..', 'all', 'default')
                       or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', name) for name in interfaces)):
            raise ValueError('Invalid proxy settings interface list.')
        reader = LinuxSources()
        settings = {}
        for family, global_keys, interface_keys in (
            ('ipv4', ('proxy_arp', 'proxy_arp_pvlan'), ('forwarding', 'medium_id')),
            ('ipv6', ('proxy_ndp',), ('forwarding', 'disable_ipv6')),
        ):
            links = {}
            for interface in ('all', *interfaces):
                values = {}
                keys = global_keys if interface == 'all' else (*global_keys, *interface_keys)
                for key in keys:
                    try:
                        raw = reader.read(f'/proc/sys/net/{family}/conf/{interface}/{key}', 32).strip()
                        value = int(raw)
                    except (OSError, ValueError):
                        continue
                    if key == 'medium_id' or value in (0, 1):
                        values[key] = value
                if values:
                    links[interface] = values
            if links:
                settings[family] = links
        return Result('completed', json.dumps(settings), 0) if settings else Result('unavailable')

    def read_firewall_history(self, since_us, until_us, *, boot_id=None, system=False):
        from .firewall_changes import HISTORY_GREP, MAX_RECORDS
        from .journal import BOOT_ID

        validate_window(since_us, until_us)
        if (since_us is None or until_us is None or type(system) is not bool
                or (boot_id is not None and (not isinstance(boot_id, str) or not BOOT_ID.fullmatch(boot_id)))):
            raise ValueError('Invalid bounded firewall history request')
        executable = trusted_tool('journalctl')
        if executable is None:
            return Result('missing')
        arguments = [executable, *(['--system'] if system else []), '--quiet', '--no-pager',
                     '--output=json', JOURNAL_OUTPUT_FIELDS, f'--lines={MAX_RECORDS+1}',
                     '--grep='+HISTORY_GREP]
        if boot_id is not None:
            arguments.append('--boot='+boot_id)
        for label, value in (('since', since_us), ('until', until_us)):
            arguments.append(f'--{label}=@{value//1000000}.{value%1000000:06d}')
        try:
            return _capture(arguments, timeout=1)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_kernel_history(self, boot_id, until_us, *, system=False):
        from .kernel_history import KERNEL_HISTORY_GREP, MAX_RECORDS
        from .journal import BOOT_ID

        validate_window(until_us=until_us)
        if (not isinstance(boot_id, str) or not BOOT_ID.fullmatch(boot_id)
                or until_us is None or type(system) is not bool):
            raise ValueError('Invalid bounded kernel history request')
        executable = trusted_tool('journalctl')
        if executable is None:
            return Result('missing')
        until = f'@{until_us // 1000000}.{until_us % 1000000:06d}'
        try:
            return _capture([executable, *(['--system'] if system else []), '--no-pager', '--quiet',
                             '--output=json', JOURNAL_OUTPUT_FIELDS, f'--lines={MAX_RECORDS+1}',
                             '--boot='+boot_id, '--until='+until, '--grep='+KERNEL_HISTORY_GREP,
                             '_TRANSPORT=kernel'], timeout=1)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_podman_events(self, since_us, until_us, *, boot_id=None, system=False):
        return self.read_journal_window(since_us, until_us, boot_id=boot_id,
                                        query='podman_events', system=system)

    def read_docker_events(self, since_us, until_us):
        template = ('{"Type":{{json .Type}},"Action":{{json .Action}},'
                    '"ID":{{json .Actor.ID}},"Name":{{json (index .Actor.Attributes "name")}},'
                    '"TimeNano":{{.TimeNano}}}')
        return self._read_docker_events(since_us, until_us, template, ('type=container', 'event=start', 'event=stop',
                                                                      'event=restart', 'event=die'))

    def read_docker_network_events(self, since_us, until_us):
        return self._read_docker_events(since_us, until_us, DOCKER_NETWORK_EVENT_FORMAT, DOCKER_NETWORK_EVENT_FILTERS)

    def read_docker_network_assignments(self):
        return self._container_get('Docker', 0, '/containers/json')

    @contextmanager
    def stream_docker_network_events(self, *, since_us=None, lifecycle=False):
        validate_window(since_us=since_us)
        executable = trusted_tool('docker')
        if executable is None:
            raise OSError('Docker client is unavailable')
        endpoint = Path('/run/docker.sock').lstat()
        if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != 0:
            raise OSError('Local Docker socket is unavailable')
        filters = DOCKER_NETWORK_EVENT_FILTERS if lifecycle else (
            'type=network', 'type=container', 'event=connect', 'event=disconnect', 'event=start', 'event=die')
        args = [executable, '--config=/dev/null', '--host=unix:///run/docker.sock', 'events', '--filter=scope=local',
                *('--filter='+value for value in filters), '--format='+DOCKER_NETWORK_EVENT_FORMAT]
        if since_us is not None:
            args.append(f'--since={since_us // 1000000}.{since_us % 1000000:06d}')
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   shell=False, env=ENVIRONMENT, cwd='/', start_new_session=True)

        def lines():
            while raw := process.stdout.readline(DOCKER_EVENT_LINE_LIMIT + 1):
                if len(raw) > DOCKER_EVENT_LINE_LIMIT or not raw.endswith(b'\n'):
                    raise ValueError('Invalid Docker event frame')
                yield raw.decode('utf-8', errors='strict')

        try:
            yield lines()
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=1)
            finally:
                process.stdout.close()

    def _read_docker_events(self, since_us, until_us, template, filters):
        validate_window(since_us, until_us)
        if since_us is None or until_us is None:
            raise ValueError('Docker history requires both time boundaries')
        until_us = min(until_us, time.time_ns() // 1000)
        if until_us < since_us:
            return Result('completed', '', 0)
        try:
            endpoint = Path('/run/docker.sock')
            meta = endpoint.lstat()
            if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != 0:
                return Result('unsupported_socket')
            executable = trusted_tool('docker')
            if executable is None:
                return Result('missing')
            since = f'{since_us // 1000000}.{since_us % 1000000:06d}'
            until = f'{until_us // 1000000}.{until_us % 1000000:06d}'
            return _capture([executable, '--config=/dev/null', '--host=unix:///run/docker.sock',
                             'events', '--since='+since, '--until='+until, '--filter=scope=local',
                             *('--filter='+value for value in filters), '--format='+template],
                            timeout=1.5)
        except FileNotFoundError:
            return Result('missing_socket')
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_container_metadata(self, runtime, reference, owner):
        if (runtime not in {'Docker', 'Podman'} or not isinstance(reference, str)
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', reference)
                or type(owner) is not int or not 0 <= owner < 2**32-1):
            raise ValueError('Invalid local container lookup')
        return self._container_get(runtime, owner, f'/containers/{reference}/json')

    def read_compose_containers(self, project, service, directory=None):
        if ((project and (not isinstance(project, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,127}', project)))
                or (service and (not isinstance(service, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', service)))):
            raise ValueError('Invalid Compose labels')
        if project:
            labels = [f'com.docker.compose.project={project}']
        else:
            if not isinstance(directory, str) or not re.fullmatch(r'/[A-Za-z0-9_.@/-]{1,254}', directory):
                raise ValueError('A literal Compose project directory is required')
            labels = [f'com.docker.compose.project.working_dir={directory}']
        if service:
            labels.append(f'com.docker.compose.service={service}')
        query = urlencode({'filters': json.dumps({'label': labels, 'status': ['running']}, separators=(',', ':'))})
        return self._container_get('Docker', 0, f'/containers/json?{query}')

    def _container_get(self, runtime, owner, resource):
        if runtime == 'Docker':
            endpoint, socket_owner = Path('/run/docker.sock'), 0
        elif owner:
            endpoint, socket_owner = Path(f'/run/user/{owner}/podman/podman.sock'), owner
        else:
            endpoint, socket_owner = Path('/run/podman/podman.sock'), 0
        try:
            for parent in endpoint.parents:
                meta = parent.lstat()
                if not stat.S_ISDIR(meta.st_mode) or meta.st_uid not in {0, socket_owner} or meta.st_mode & 0o022:
                    return Result('unsupported_socket')
            meta = endpoint.lstat()
            if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != socket_owner or meta.st_mode & 0o002:
                return Result('unsupported_socket')
            executable = trusted_tool('curl')
            if executable is None:
                return Result('missing')
            args = [executable, '--disable', '--silent', '--fail', '--noproxy', '*', '--proto', '=http',
                    '--unix-socket', str(endpoint), '--max-time', '0.7', '--max-filesize', '262144', '--url']
            response = _capture(args + [f'http://localhost/v1.40{resource}'], timeout=1, limit=262144)
            if runtime == 'Docker' and response.state == 'completed' and response.returncode == 22:
                return _capture(args + [f'http://localhost/v1.44{resource}'], timeout=1, limit=262144)
            return response
        except FileNotFoundError:
            return Result('missing_socket')
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_etckeeper_history(self):
        """Read object history from the fixed system-owned /etc repository."""
        paths = [Path('/etc'), Path('/etc/.git'), Path('/etc/etckeeper'),
                 Path('/etc/etckeeper/etckeeper.conf')]
        try:
            for path in paths:
                meta = path.lstat()
                expected = stat.S_ISREG if path == paths[-1] else stat.S_ISDIR
                if not expected(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
                    return Result('unsupported_repository')
            executable = trusted_tool('git')
            if executable is None:
                return Result('missing')
            return _capture([executable, '--no-pager', '--git-dir=/etc/.git',
                '-c', 'safe.directory=/etc/.git', '-c', 'core.hooksPath=/dev/null',
                'log', '--first-parent', '--diff-merges=first-parent', '--name-status', '-z',
                '--no-renames', '--no-ext-diff', '--no-textconv', '--no-notes', '--no-show-signature',
                '--no-color', '--max-count=65', '--format=format:%x00%x1e%H%x00%ct%x00%P%x00', 'HEAD', '--'],
                timeout=1, git_readonly=True)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_system_resources(self,kind,sample_seconds):
        import math
        if (not isinstance(kind,str) or kind not in {'processes','filesystems','disks'} or type(sample_seconds) not in {int,float}
                or not math.isfinite(sample_seconds) or not 0.05<=sample_seconds<=1):
            raise ValueError('Invalid resource inquiry')
        helper=str(Path(__file__).with_name('_system_exec.py').resolve())
        try:return _capture([sys.executable,'-I','-B','-S',helper,kind,str(sample_seconds)],limit=1048576)
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return Result('unavailable')

    def read_raid_service_usage(self, targets):
        from .raid_service_usage import selectors

        selectors(targets)
        helper = str(Path(__file__).with_name('_system_exec.py').resolve())
        try:
            return _capture([sys.executable, '-I', '-B', '-S', helper, 'raid-services',
                             json.dumps(targets, separators=(',', ':'))], limit=524288)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_http_peer(self, server, client):
        """Read the observed server side of one numeric loopback TCP connection."""
        def endpoint(value):
            host, port = value
            if not isinstance(host, str):
                raise ValueError('Expected a numeric IP address')
            address = ip_address(host)
            if not address.is_loopback or (address.version == 6 and (address.scope_id or address.ipv4_mapped)):
                raise ValueError('Expected an unscoped loopback address')
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('Invalid TCP port')
            host = f'[{address}]' if address.version == 6 else str(address)
            return address.version, f'{host}:{port}'

        family, source = endpoint(server)
        peer_family, destination = endpoint(client)
        if family != peer_family:
            raise ValueError('Mismatched TCP address families')
        executable = trusted_tool('ss')
        if executable is None:
            return Result('missing')
        try:
            # Selecting both protocols makes ss include the protocol column. The reader matches TCP only.
            # An IPv4 client can have a mapped IPv6 peer on a dual-stack listener.
            return _capture([executable, '-H', '-n', '-O', '-a', '-t', '-u', '-p',
                             'src', source, 'and', 'dst', destination], timeout=0.5, limit=16384)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_http_service(self, unit):
        return self._read_service_properties(unit, HTTP_SERVICE_PROPERTIES, timeout=0.5, limit=8192)

    def read_container_unit(self, unit):
        return self._read_service_properties(unit, CONTAINER_UNIT_PROPERTIES, timeout=0.5, limit=8192)

    def read_active_service_units(self):
        executable = trusted_tool('systemctl')
        if executable is None:
            return Result('missing')
        try:
            return _capture([executable, '--system', '--no-pager', '--no-ask-password', '--plain', '--full',
                             '--no-legend', '--type=service', '--state=active', 'list-units'], timeout=0.8, limit=65536)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_container_exec(self, unit):
        validate_service_unit(unit)
        executable = trusted_tool('busctl')
        if executable is None:
            return Result('missing')
        escaped = ''.join(chr(byte) if (65 <= byte <= 90 or 97 <= byte <= 122 or index and 48 <= byte <= 57)
                          else f'_{byte:02x}' for index, byte in enumerate(unit.encode('ascii')))
        try:
            return _capture([executable, '--system', '--no-pager', '--auto-start=no', '--allow-interactive-authorization=no',
                             '--json=short', 'get-property', 'org.freedesktop.systemd1',
                             '/org/freedesktop/systemd1/unit/'+escaped, 'org.freedesktop.systemd1.Service', 'ExecStart'],
                            timeout=0.5, limit=32768)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_http_worker_identity(self, unit, pid, boot_id):
        validate_service_unit(unit)
        if type(pid) is not int or not 1 < pid < 2**31:
            raise ValueError('Invalid worker PID')
        if not isinstance(boot_id, str) or not re.fullmatch(r'[0-9a-f]{32}', boot_id) or boot_id == '0' * 32:
            raise ValueError('Invalid worker boot ID')
        executable = trusted_tool('journalctl')
        if executable is None:
            return Result('missing')
        fields = '_PID,_TRANSPORT,_SYSTEMD_UNIT,_SYSTEMD_CGROUP,_SYSTEMD_INVOCATION_ID'
        try:
            return _capture([executable, '--system', '--boot=' + boot_id, '--output=json', '--no-pager',
                             '--quiet', '--output-fields=' + fields, f'--lines={HTTP_WORKER_JOURNAL_ROWS}',
                             f'_PID={pid}', '_SYSTEMD_UNIT=' + unit], timeout=0.5, limit=65536)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_http_response_writer(self, token, boot_id):
        if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{32}', token):
            raise ValueError('Invalid HTTP probe identity')
        if not isinstance(boot_id, str) or not re.fullmatch(r'[0-9a-f]{32}', boot_id) or boot_id == '0' * 32:
            raise ValueError('Invalid HTTP probe boot ID')
        executable = trusted_tool('journalctl')
        if executable is None:
            return Result('missing')
        fields = ','.join(('_PID', '_TRANSPORT', '_SYSTEMD_UNIT', '_SYSTEMD_CGROUP', '_SYSTEMD_INVOCATION_ID',
                           'HTTP_RESPONSE_STATUS_CODE', HTTP_PROBE_FIELD, HTTP_WRITTEN_FIELD, HTTP_SOCKET_FIELD))
        try:
            return _capture([executable, '--system', '--boot=' + boot_id, '--output=json', '--no-pager',
                             '--quiet', '--output-fields=' + fields, f'--lines={HTTP_PROBE_JOURNAL_ROWS + 1}',
                             f'{HTTP_PROBE_FIELD}={token}'], timeout=0.5, limit=32768)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable')

    def read_service_properties(self, unit):
        return self._read_service_properties(unit, SERVICE_PROPERTIES)

    def _read_service_properties(self, unit, keys, *, timeout=2, limit=262144):
        validate_service_unit(unit)
        executable=trusted_tool('systemctl')
        if executable is None: return Result('missing')
        try:
            return _capture([executable,'show','--no-pager','--no-ask-password','--all',
                '--property='+','.join(keys),'--',unit], timeout=timeout, limit=limit, utc=True)
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError): return Result('unavailable')

    def read_service_journal(self, unit, *, since_us=None, until_us=None, boot_id=None):
        validate_service_unit(unit)
        validate_window(since_us,until_us)
        if (since_us is None)!=(until_us is None):
            raise ValueError('Service period requires both time boundaries')
        if boot_id is not None and (not isinstance(boot_id,str) or not re.fullmatch(r'[0-9a-f]{32}',boot_id)):
            raise ValueError('Invalid service journal boot filter')
        scope=['--boot='+boot_id] if boot_id is not None else ['--boot=0'] if since_us is None else []
        if since_us is not None:
            scope.extend(
            f'--{label}=@{value//1000000}.{value%1000000:06d}'
            for label,value in (('since',since_us),('until',until_us)))
        executable=trusted_tool('journalctl')
        if executable is None: return Result('missing')
        try:
            return _capture([executable,'--system',*scope,'--unit='+unit,'--lines=201',
                '--output=json','--no-pager','--quiet',
                JOURNAL_OUTPUT_FIELDS],utc=True)
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError): return Result('unavailable')

    def read_atop(self, date: str, start: int, end: int) -> Result:
        return self._read_atop(date, start, end, extended=False)

    def read_sysstat(self, date: str, start: int, end: int) -> Result:
        from .recordings import open_sysstat_recording, recording_date
        from .sysstat_history import MAX_BYTES, PRELUDE_SECONDS, WINDOW_SECONDS

        recording_date(date)
        if (type(start) is not int or type(end) is not int or not 0 <= start <= end
                or end - start > WINDOW_SECONDS + PRELUDE_SECONDS or start // 86400 != end // 86400):
            raise ValueError('Invalid Sysstat replay window')
        executable = trusted_tool('sadf')
        if executable is None:
            return Result('missing')
        descriptor = None
        try:
            first, last = (datetime.fromtimestamp(value, timezone.utc).strftime('%H:%M:%S')
                           for value in (start, end))
            descriptor = open_sysstat_recording(date)
            return _capture([executable, '-j', '-s', first, '-e', last, f'/proc/self/fd/{descriptor}',
                             '--', '-u', '-r', '-S', '-W', '-d', '-n', 'DEV,EDEV', '-q', 'PSI'],
                            timeout=2.5, limit=MAX_BYTES, pass_fds=(descriptor,), utc=True)
        except FileNotFoundError:
            return Result('recording_missing')
        except PermissionError:
            return Result('permission_denied')
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
            return Result('unavailable')
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def read_atop_extended(self, date: str, start: int, end: int) -> Result:
        return self._read_atop(date, start, end, extended=True)

    def _atop_has_cgroups(self, executable, helper):
        if not hasattr(self, '_atop_cgroup_support'):
            try:
                version = _capture([sys.executable, '-I', '-B', helper, '--version', executable],
                                   timeout=0.5, limit=4096)
                match = re.match(r'Version:\s+([0-9]{1,3})\.([0-9]{1,3})\.', version.stdout)
                self._atop_cgroup_support = (version.returncode == 0 and match is not None
                                            and (int(match[1]), int(match[2])) >= (2, 11))
            except (OSError, ValueError, subprocess.SubprocessError):
                self._atop_cgroup_support = False
        return self._atop_cgroup_support

    def _read_atop(self, date: str, start: int, end: int, *, extended: bool) -> Result:
        from .recordings import open_recording, recording_date
        recording_date(date)
        if (type(start) is not int or type(end) is not int or not 0 <= start <= end
                or end - start > 7200):
            raise ValueError("Invalid recording time window")
        executable = trusted_tool("atop")
        if executable is None:
            return Result("missing")
        descriptor = None
        try:
            window = [datetime.fromtimestamp(value, timezone.utc).strftime('%Y%m%d%H%M%S')
                      for value in (start, end)]
            descriptor = open_recording(date)
            helper = str(Path(__file__).with_name('_atop_exec.py').resolve())
            from .atop import window_boundary
            profile = ['extended'] if extended else []
            command = [sys.executable, '-I', '-B', helper, executable, str(descriptor), *window]
            boundary = lambda output: window_boundary(output, end, extended=extended)
            if extended and self._atop_has_cgroups(executable, helper):
                result = _capture([*command, 'extended-cgroups'], pass_fds=(descriptor,), end_when=boundary)
                if result.state != 'output_limit':
                    return result
                os.lseek(descriptor, 0, os.SEEK_SET)
            return _capture([*command, *profile], pass_fds=(descriptor,), end_when=boundary)
        except FileNotFoundError:
            return Result("recording_missing")
        except PermissionError:
            return Result("permission_denied")
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
            return Result("unavailable")
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def read_boot(self, boot_id: str) -> Result:
        return self._read_boot(boot_id, system=False)

    def read_login_session_properties(self, identities):
        if (not isinstance(identities,list) or not 1<=len(identities)<=64
                or any(not isinstance(value,str) or not re.fullmatch(r'(?:[0-9]{1,10}|c[0-9]{1,10})',value) for value in identities)
                or len(set(identities))!=len(identities)):
            raise ValueError('Invalid local session identities')
        executable=trusted_tool('loginctl')
        if executable is None:return Result('missing')
        try:
            return _capture([executable,'show-session',*identities,'--no-pager','--no-ask-password','--all',
                '--property=Id','--property=Name','--property=User','--property=TTY','--property=Timestamp',
                '--property=RemoteHost','--property=State','--property=Type','--property=Class'],utc=True)
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return Result('unavailable')

    def read_journal_window(self, since_us, until_us, *, boot_id=None, query=None, system=False):
        """Read one bounded time window; boot identity is an optional filter."""
        validate_window(since_us,until_us)
        if boot_id is None and (since_us is None or until_us is None):
            raise ValueError('Unfiltered journal queries require both time boundaries')
        if boot_id is not None and (not isinstance(boot_id,str) or not re.fullmatch(r'[0-9a-f]{32}',boot_id)):
            raise ValueError('Invalid optional boot filter')
        if type(system) is not bool or (query is not None and (not isinstance(query,str) or query not in EVENT_FILTERS)):
            raise ValueError('Invalid journal query')
        executable=trusted_tool('journalctl')
        if executable is None: return Result('missing')
        arguments=['--lines=501','--output=json','--no-pager','--quiet',
                   JOURNAL_OUTPUT_FIELDS]
        if boot_id is not None: arguments.append('--boot='+boot_id)
        for label,value in (('since',since_us),('until',until_us)):
            if value is not None: arguments.append(f'--{label}=@{value//1000000}.{value%1000000:06d}')
        if query is not None: arguments.extend(EVENT_FILTERS[query])
        if system: arguments.insert(0,'--system')
        try: return _capture([executable,*arguments])
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError): return Result('unavailable')

    def read_system_boot(self, boot_id: str) -> Result:
        return self._read_boot(boot_id, system=True)

    def read_boot_until(self, boot_id: str, until_us: int, *, system=False) -> Result:
        if type(until_us) is not int or not 0 <= until_us <= MAX_REALTIME_US:
            raise ValueError("Invalid journal time boundary")
        return self._read_boot(boot_id, system=system, until_us=until_us)

    def read_boot_window(self, boot_id: str, since_us: int, *, until_us=None, system=False) -> Result:
        if since_us is None:
            raise ValueError("A journal start boundary is required")
        validate_window(since_us, until_us)
        return self._read_boot(boot_id, system=system, since_us=since_us, until_us=until_us)

    def read_event_candidates(self, boot_id: str, query: str, *, system=False, since_us=None, until_us=None) -> Result:
        if not isinstance(query, str) or query not in EVENT_FILTERS:
            raise ValueError("Invalid event query")
        return self._read_boot(boot_id, system=system, query=query, since_us=since_us, until_us=until_us)

    def read_ssh_candidates(self, boot_id: str, *, system=False, since_us=None, until_us=None) -> Result:
        return self._read_boot(boot_id, system=system, query='ssh_events', since_us=since_us, until_us=until_us)

    def read_ssh_page(self, since_us, until_us, *, boot_id=None, system=False, cursor=None):
        """Oldest-first bounded SSH page; never write a cursor file or follow logs."""
        from .journal import CURSOR,BOOT_ID
        validate_window(since_us,until_us)
        if until_us is None or (since_us is None and boot_id is None):raise ValueError('SSH query requires a bounded scope')
        if boot_id is not None and (not isinstance(boot_id,str) or not BOOT_ID.fullmatch(boot_id)):raise ValueError('Invalid SSH boot filter')
        if type(system) is not bool or cursor is not None and (not isinstance(cursor,str) or not CURSOR.fullmatch(cursor)):raise ValueError('Invalid SSH page options')
        executable=trusted_tool('journalctl')
        if executable is None:return Result('missing')
        arguments=['--lines=+200','--output=json','--no-pager','--quiet',
            JOURNAL_OUTPUT_FIELDS]
        if system:arguments.insert(0,'--system')
        if boot_id is not None:arguments.append('--boot='+boot_id)
        if cursor is not None:arguments.append('--after-cursor='+cursor)
        for label,value in (('since',since_us),('until',until_us)):
            if value is not None:arguments.append(f'--{label}=@{value//1000000}.{value%1000000:06d}')
        try:return _capture([executable,*arguments,*EVENT_FILTERS['ssh_events']])
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return Result('unavailable')

    def read_firewall_candidates(self, boot_id: str, *, system=False, since_us=None, until_us=None) -> Result:
        return self._read_boot(boot_id, system=system, query='firewall_events', since_us=since_us, until_us=until_us)

    def read_fail2ban(self,jail,query):
        if not isinstance(jail,str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',jail):raise ValueError('Invalid Fail2ban jail')
        if query not in {'status','maxretry','findtime','bantime','actions'}:raise ValueError('Unsupported Fail2ban read')
        executable=trusted_tool('fail2ban-client')
        if executable is None:return Result('missing')
        args=['status',jail] if query=='status' else ['get',jail,query]
        try:return _capture([executable,*args])
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return Result('unavailable')

    def read_fail2ban_journal(self,since_us,until_us,*,boot_id=None,system=False):
        validate_window(since_us,until_us)
        if until_us is None or since_us is None and boot_id is None:raise ValueError('Bounded Fail2ban journal scope required')
        if boot_id is not None and (not isinstance(boot_id,str) or re.fullmatch('[0-9a-f]{32}',boot_id) is None):raise ValueError('Invalid boot filter')
        if type(system) is not bool:raise ValueError('Invalid journal scope')
        executable=trusted_tool('journalctl')
        if executable is None:return Result('missing')
        args=['--unit=fail2ban.service','--lines=201','--output=json','--no-pager','--quiet',
            JOURNAL_OUTPUT_FIELDS]
        if system:args.insert(0,'--system')
        if boot_id is not None:args.append('--boot='+boot_id)
        for label,value in (('since',since_us),('until',until_us)):
            if value is not None:args.append(f'--{label}=@{value//1000000}.{value%1000000:06d}')
        try:return _capture([executable,*args])
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return Result('unavailable')

    def read_fail2ban_log(self,previous=False):
        if type(previous) is not bool:raise ValueError('Invalid Fail2ban log selection')
        helper=str(Path(__file__).with_name('_firewall_log.py').resolve())
        try:
            result=_capture([sys.executable,'-I','-B',helper,'previous' if previous else 'current'])
            if result.state=='completed' and result.returncode==0:
                import json
                value=json.loads(result.stdout)
                if isinstance(value,dict) and value.get('reader_state') in {'file_missing','file_access_denied','unsupported_encoding','unsafe_file','file_unavailable'}:
                    return Result(value['reader_state'],returncode=result.returncode)
            return result
        except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):return Result('unavailable')

    def _read_boot(self, boot_id: str, *, system: bool, query=None, until_us=None, since_us=None) -> Result:
        validate_window(since_us, until_us)
        if query is not None and (not isinstance(query, str) or query not in EVENT_FILTERS):
            raise ValueError("Invalid event query")
        if type(system) is not bool:
            raise ValueError("Invalid journal scope")
        if not isinstance(boot_id, str) or not re.fullmatch(r"[0-9a-f]{32}", boot_id):
            raise ValueError("Invalid boot identity")
        executable = trusted_tool("journalctl")
        if executable is None:
            return Result("missing")
        arguments = ["--boot=" + boot_id, "--lines=501", "--output=json", "--no-pager", "--quiet",
                     JOURNAL_OUTPUT_FIELDS]
        if query is not None:
            arguments.extend(EVENT_FILTERS[query])
        if since_us is not None:
            arguments.append(f"--since=@{since_us // 1000000}.{since_us % 1000000:06d}")
        if until_us is not None:
            arguments.append(f"--until=@{until_us // 1000000}.{until_us % 1000000:06d}")
        if system:
            arguments.insert(0, "--system")
        try:
            return _capture([executable, *arguments])
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            return Result("unavailable")

    def read_firewalld_settings(self, kind, name):
        methods = {'zone': ('org.fedoraproject.FirewallD1.zone', 'getRichRules'),
                   'policy': ('org.fedoraproject.FirewallD1.policy', 'getPolicySettings'),
                   'service': ('org.fedoraproject.FirewallD1', 'getServiceSettings2')}
        if kind not in methods or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', name):
            raise ValueError('Unsupported Firewalld object')
        executable = trusted_tool('busctl')
        if executable is None:
            return Result('missing')
        interface, method = methods[kind]
        try:
            return _capture([executable, *FIREWALLD_BUS, interface,
                             method, 's', name])
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            return Result('unavailable')

    def available(self, name: str) -> bool:
        return trusted_tool(name) is not None

    def run(self, command: Command) -> Result:
        tool, arguments = CATALOG[command]
        executable = trusted_tool(tool)
        if executable is None:
            return Result("missing")
        try:
            if command==Command.LOGIN_SESSIONS:
                return _capture([executable,*arguments],utc=True)
            if tool in {'iptables','ip6tables','iptables-save','ip6tables-save'}:
                return _capture([executable,*arguments],invocation_name=tool)
            return _capture([executable, *arguments])
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            return Result("unavailable")
