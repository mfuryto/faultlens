# Faultlens CLI reference

Detailed commands, collection bounds, exit codes and evidence interpretation. For
installation and a short introduction, start with the [README](../README.md).
TUI navigation and saved preferences are covered in the [workspace guide](tui.md).

## Commands

Run as the current user with existing source permissions. With no command,
`faultlens` opens the terminal workspace.

| Command | Purpose |
| --- | --- |
| `faultlens` / `faultlens tui` | Primary terminal workspace |
| `faultlens investigate` | Problems now, a chosen period or before restart |
| `faultlens status` | Current measurements, process CPU/RSS, mount space/inodes and login sessions |
| `faultlens service --unit NAME.service` | Service state, retained logs, explanations and next steps |
| `faultlens health` | Operational symptoms and diagnostic readiness |
| `faultlens check` | Tools, services and recording setup |
| `faultlens network` | Current network counters; optional socket snapshot |
| `faultlens ports` | Listener bindings/owners, conditional filtering, forwarding and external verification guidance |
| `faultlens security` | Supporting network/authentication/firewall evidence |
| `faultlens history` | Accessible boot listing |
| `faultlens incidents` | Bounded summaries from retained boots |
| `faultlens diagnose` | Technical single-boot compatibility reader |
| `faultlens record-disk-health [--json]` | Save one set of supported SMART and NVMe readings for Storage |
| `faultlens verify-http-trace` | Run both bundled shared-socket checks using existing systemd and eBPF access |
| `faultlens --help` / `--version` | Options / application version |

For a source checkout, substitute `.venv/bin/python bin/faultlens` for the installed
launcher. Source setup and software tests are in [Development](development.md).

### Start with a problem

```sh
faultlens investigate
faultlens investigate --since '2026-11-19T10:00:00+01:00' --until '2026-11-19T11:00:00+01:00'
faultlens investigate --mode before-restart
```

Current measurements describe now; a historical period does not require a boot filter.
`--system-journal` selects accessible system logs without granting permission. Use
`--details` for technical context, `--json` for structured results and `--show-evidence`
when original diagnostic records are needed. Missing/unreadable logs remain unassessed.

### Investigate one failed service

Available from version 1.0.1. Earlier packages do not contain the service reader.

```sh
faultlens service --unit apparmor.service
faultlens service --unit apparmor.service --details
faultlens service --unit apparmor.service --json
```

In the workspace, open Health → Failed services → a service row with Enter. Status
and logs load on entry. Read the reported error, its meaning and next step; open
**Logs** for surrounding messages or **Original fields** for exact references.
`r` refreshes and Esc returns/cancels. In the workspace, **Investigate → A selected
period** sets the log bounds for service views. The service view displays the queried
period alongside the current manager state.

The reader queries structured `systemctl show` properties and up to 200 accessible
system-journal records for one literal service name, including manager messages
about the unit. The CLI defaults to the current boot. Supply both `--since` and
`--until` with explicit time zones to query an inclusive period across visible
boots. Existing journal permissions and retention determine coverage.

AppArmor include-open failures and loader numeric errors have separate message
explanations. The source-reported profile, line and include are shown as data; they
are never opened or executed automatically. A missing file, permissions, packaging
problems, actual loaded policy and the relationship between errors remain unverified.
A small set of common error phrases also offers conditional investigation guidance.
Unmatched messages remain readable and are not treated as a no-fault verdict.

### General service workflow (development after 1.0.1)

The same inquiry applies to any supported literal system `.service` name. Manager
results such as exit failure, signal/core-dump, timeout, watchdog, OOM kill, start
limit, resource/protocol/condition and unit-load errors have shared interpretations.
Exit/signal numbers remain reported values; arbitrary application exit codes do
not receive guessed application-specific meanings.

In Health, open a failed service, then **Messages**. Explained reports and error/
warning messages are prioritized, with every retained information/unknown message
still accessible. Enter opens one actual message, its meaning, next step and reported
invocation scope. **Context** opens up to three neighboring records on either side.
**Investigate period** selects two minutes before/after that journal receipt time;
boot remains optional and journal scope follows Settings. **Current System/Network**
requests a current comparison snapshot, which cannot prove earlier conditions.

Same/different invocation IDs are reported metadata associations, not authentication
or causal proof. Missing, malformed or manager-only identity remains unverified.
AppArmor remains an additional specific rule; no service product is required for the
shared workflow. See [scope and acceptance](architecture/general-service-troubleshooting.md).

### Additional examples

```sh
faultlens
faultlens status
faultlens status --json
faultlens status --sample-seconds 0.2
faultlens check
faultlens check --json
faultlens check --history
faultlens check --history --json
faultlens incidents --system-journal --boot-count 3
faultlens network --json
faultlens security --json
faultlens history
faultlens history --system-journal
faultlens diagnose --boot 0 --system-journal --search-firewall --json
faultlens diagnose --boot 0 --system-journal --search-ssh --json
faultlens diagnose --boot 0 --system-journal --show-evidence --json
faultlens diagnose --previous-boot
faultlens diagnose --previous-boot --pstore
faultlens diagnose --previous-boot --pstore-archive --json
faultlens diagnose --boot -2 --json
faultlens diagnose --boot 0 --system-journal --json
faultlens diagnose --boot 0 --system-journal --search-events --json
faultlens diagnose --previous-boot --atop-date 20261114 --json
```

`python3 -m faultlens` is an equivalent entry point from the repository root. The
launcher can also be invoked by absolute path from another directory. No installation
or root access is required. Python source imports may create normal bytecode caches;
the launcher disables them. Faultlens does not save reports or change system settings.

Status covers sampled aggregate CPU, load, RAM/swap, root filesystem capacity,
cumulative per-device I/O and interface counters, visible process count, kernel/boot
information and the systemd manager state where available. Independent sources add
current process CPU/RSS and mount-specific space/inodes within declared bounds;
this is not complete process or filesystem inventory. `check` inspects optional
utilities, journal directory presence, visible prior boots, and journald/atop service
state. It never reads out raw log entries or claims that a directory proves recording.

`check --history` additionally inspects explicit merged journald settings, literal Atop
defaults, log filesystem capacity and bounded recording metadata. It supplies review
recommendations without changing settings. Configuration snapshots do not prove running
state or retained coverage. The merged-config probe uses portable cat-config without --tldr; unsupported
or inaccessible sources remain unavailable. See [preservation assessment](architecture/phase-2-preservation.md).

History lists accessible boot IDs. Diagnose resolves a selected boot to an immutable
ID and analyzes at most 500 accessible tail records for specific kernel OOM, panic,
I/O/ext4 error, supported watchdog/blocked-task and OverlayFS reuse reports, and
structured systemd event signatures. Findings retain references,
reasoning, confidence and limitations. Raw journal messages are processed in bounded memory. `--show-evidence` exposes
retained original messages and cursors locally; summaries remain concise. The SSH
view includes identities and original candidate records. No diagnostic evidence is saved or
uploaded automatically. Missing evidence and root causes
remain Unknown. See [journal analysis scope](architecture/phase-2-journal.md)
and [kernel stall report rules](architecture/phase-2-stall-rules.md).
Detector findings show checked reported measurements without task names or PID;
they do not establish a whole-system freeze or a cause.
[OverlayFS findings](architecture/phase-2-overlayfs-rule.md) confirm a historical
layer-reuse warning, not an identified container or active current mount conflict.
Diagnose also reports the retained journal window, finding positions and clock-mapping
variation. Long intervals between records are not classified as missing logs or downtime.
See [chronology and coverage](architecture/phase-2-reconstruction.md).
The default journal scope is everything accessible to the current user; it can lack
system evidence. `--system-journal` explicitly selects accessible system journals for
both listing and diagnosis without granting access. Use history with the same flag
when selecting boot indices. `diagnose --boot-id` can instead select an exact listed
identity across index changes; it cannot be combined with the other boot selectors.
See [stable boot selection](architecture/phase-2-boot-selection.md).
`--until-us` can end the ordinary tail at a reference's exact `realtime_us` value
to inspect an older bounded window. Add `--since-us` to select an inclusive start,
or use it alone for a start-bounded tail. Reversed ranges are rejected; the 500-record
cap still applies. All requested journal searches, including broader event, SSH and
firewall searches, use the same inclusive receipt-time bounds. See
[historical journal windows](architecture/phase-2-journal-window.md).
`incidents --boot-count 3` summarizes previous visible boots from one listing;
`--system-journal` preserves explicit scope and `--include-current` opts in to boot 0.
See [multi-boot overview](architecture/phase-2-overview.md) and the
[phase 2 acceptance review](architecture/phase-2-acceptance.md) for delivered
behavior, verification status and remaining product scope.
`diagnose --atop-date YYYYMMDD --atop-extended --json` opts in to bounded
[historical disk, network and process context](architecture/phase-2-atop-extended.md).
Disk/interface names, PID/TGID, process names and wait channels are visible locally.
Both Atop profiles retain the recorded hostname and replay lines; use --json or
--show-evidence to inspect them. Recorded identity/activity does not establish a cause.
[Historical CPU accounting](architecture/phase-2-atop-cpu.md) separates Atop
execution, idle, I/O-wait and steal shares. These interval measurements do not
establish disk failure, provider contention or an incident cause.
[Journal-driver loss findings](architecture/phase-2-journal-loss.md) recognize
structured suppression and missed-kernel-message reports in the ordinary window.
They do not identify missing contents or establish full logging coverage.
Source counts and safe collection status are reported;
completeness remains unknown. See [journal scope](architecture/phase-2-journal-scope.md).
`--search-events` adds two bounded selected-boot searches for kernel warning/error
candidates and supported structured systemd events. Results appear separately in
`event_search`; filtered spans are not continuous coverage. See [targeted search limits](architecture/phase-2-targeted-search.md).
Each query also supplies `candidate_review` with recorded priority counts, reasons
for non-matches and at most 20 normalized example references. Unclassified does not
mean harmless; raw messages are not shown. See [candidate review](architecture/phase-2-candidate-review.md).

`--atop-date YYYYMMDD` optionally reads a protected local recording through the
installed Atop tool, adding CPU/memory/swap samples and Possible wall-time overlaps.
It never asserts shared host/boot identity or a root cause. Atop remains optional;
without this explicit flag it is not invoked. See [Atop setup and limits](architecture/phase-2-atop.md).
Recording begins only after Atop installation; old measurements cannot be recreated.
Filename-date gaps appear in `check --history`; replayed sample intervals add Possible
coverage gaps to `diagnose --atop-date`. Neither proves a recorder outage or continuity.

`diagnose --pstore` optionally inspects bounded live pstore records for panic signatures.
It retains source references and original crash content locally without associating
records with the selected boot. Use --json or --show-evidence to inspect full content. Access denial or no visible records does not exclude a crash.
No extra package, root execution or system changes are required by Faultlens; restricted
records remain unavailable. See [coverage and pstore scope](architecture/phase-2-coverage-pstore.md).
`--pstore-archive` separately requests bounded raw records from the fixed systemd
archive; it can be combined with `--pstore`. Reconstructed copies and unsupported
layouts are excluded. See [archive scope](architecture/phase-2-pstore-archive.md).

Evidence can be sensitive even in summary form. Output stays on your terminal/stdout;
review it before manually redirecting or sharing it. No automatic exports or uploads
exist. Missing/denied/malformed sources are explicitly unavailable, not healthy zeros.
JSON includes units, source, confidence, explanations, thresholds and limitations.
CPU/network counters may reflect a host or namespace rather than cgroup limits.

For an optional local consistency check against trusted `free`, `df`, `uname`'s
kernel interface and the Linux boot clock:

```sh
python3 scripts/validate_local.py
python3 scripts/validate_local.py --json
```

The comparison prints only PASS/MISMATCH/UNAVAILABLE and fixed explanations, never
raw machine values. It saves nothing and does not run automatically in CI. Validation
exit codes are separate: 0 means all eight comparisons matched within documented
tolerances, 1 means a mismatch, 2 means incomplete/unsupported validation, and 130
means interrupted. A mismatch can reflect collection-time differences; a pass is
not proof of host health. See [measurement validation](validation.md).

One-shot CLI exit codes: 0 means a report was rendered (including partial/unavailable observations),
1 means unsupported platform or collection/rendering failure, 2 means invalid arguments,
and 130 means interrupted collection. Inspect observation states for warnings or gaps;
exit 0 does not assert that the system is healthy. TUI exit 0 means orderly exit.
`health` combines current operational readings, a bounded failed-service listing and
diagnostic readiness; `check` remains readiness-only. Calendar history filters and
configuration changes remain unimplemented. The TUI now exposes the existing
read-only adapters; see [terminal navigation](tui.md).

Pstore and its systemd archive now expose collected relative filenames, file metadata
and original content locally. Use --json or --show-evidence for full content;
binary/expansion-heavy content is losslessly base64-encoded. Collection and signature
analysis availability are separate. See [pstore admin views](architecture/phase-3-pstore-admin.md).

See [dependencies and feature requirements](dependencies.md) before installing
optional tools. Executable availability alone does not prove feature readiness.

`network` and `security` take two bounded local counter snapshots for per-interface
rates and selected TCP indicators. Confirmed counter growth never confirms an attack;
security assessment remains Unknown. Counter-only collection has no endpoints;
`--sockets` adds numeric local TCP/UDP endpoints. No packet capture or external
probes are performed. Opt-in SSH journal observations and local original evidence views are described in
[SSH analysis](architecture/phase-3-ssh.md). Opt-in [firewall log observations](architecture/phase-3-firewall.md) preserve
reported UFW labels and packet context, without claiming verified verdicts. Active
policy inspection, broader authentication methods and verified attack attribution remain future work. See [phase 3 network scope](architecture/phase-3-network.md).

Optional current TCP/UDP endpoints (numeric addresses and ports remain visible):

```sh
faultlens network --sockets
faultlens security --sockets --json
```

This uses the locally installed `ss` without remote probes or elevation. A binding
is not proof of external reachability. See [socket scope](architecture/phase-3-sockets.md).

Phase 3 CLI implementation is complete within its documented source bounds.
[Acceptance and detection rules](architecture/phase-3-acceptance.md) describe
current UDP/TCP pressure counters, SSH failure bursts, logged multi-port/UDP
patterns and historical traffic-rate anomalies. A possible indicator is never a
confirmed attack or root cause. Historical rules analyze only evidence explicitly
requested with the existing options:

```sh
faultlens diagnose --previous-boot --system-journal --search-ssh --search-firewall --json
faultlens diagnose --previous-boot --atop-date 20260101 --atop-extended --json
```

Replace the example recording date with an existing local recording. Historical
traffic comparison needs at least six comparable contiguous samples; missing
history remains explicit rather than generating an all-clear.

## Understand readings and findings

Default CLI results and the TUI explain what was observed, what it can mean and
what to investigate next. Missing evidence is distinct from a failure; confirmed
reports are distinct from confirmed causes. Original identities and measurements
remain inspectable without privacy masking.

```sh
faultlens status
faultlens status --details
faultlens diagnose --previous-boot --show-evidence --json
```

Use --details for the existing technical text view, --json for the unchanged
structured schema, and --show-evidence for retained ordinary journal originals.
Optional sources still require their existing flags. In the TUI, open Summary and
next steps or select a reading/finding; Technical details and Evidence Explorer
retain original objects. See [readable results](readable-results.md).

Readable `diagnose` output starts with a fault-investigation narrative: actual
retained message excerpts, UTC receipt timestamps, explanations and next steps. It
retains evidence locally in memory for this view. `--json` keeps its existing
explicit `--show-evidence` contract; `--details` remains the technical view.
`incidents` additionally retains up to three 512-character report excerpts per
examined boot with references and named problems. These are administrator data,
not anonymized examples. Complete originals are available through explicit diagnosis.
Atop replay covers a bounded two-hour window around the last retained journal receipt
in one explicitly dated recording; other capture limits and clock protections remain.

## Select an incident by date and time

Use explicit timezone offsets or UTC; Faultlens does not guess the host timezone:

```sh
faultlens diagnose --previous-boot --system-journal --search-events \
  --since '2026-11-14T23:20:00+01:00' \
  --until '2026-11-14T23:40:00+01:00'
```

Replace the example dates with the incident period and select the relevant boot.
`--since`/`--until` accept ISO dates with `T` or a space, hour/minute, optional
seconds and at most six fractional digits, followed by `Z` or `+HH:MM`/`-HH:MM`.
Timezone-free and relative expressions are rejected. The corresponding `--since-us`
and `--until-us` options remain exact Unix microseconds; each human/numeric pair is
mutually exclusive. Inclusive bounds apply to every requested journal query before
the record cap and are validated again on returned records. Empty bounded results
do not fall back to a whole boot.

With `investigate --atop-date YYYYMMDD`, the flag opts in to replay and
Investigate selects the standard local recording dates from its time window.
Replay is limited to two hours and at most two dates. Missing dates are reported
separately and usable samples are kept. The technical `diagnose` command uses
the explicit filename date. Pstore remains unattributed to a time or boot. See [time-selection design](architecture/incident-time-window.md).

### Sysstat history

Request existing Sysstat recordings as separate historical context for a
selected period:

```bash
faultlens investigate --mode period --since 2026-12-09T19:00:00Z --until 2026-12-09T19:30:00Z --sysstat-history
```

This optional source uses trusted `sadf` and date-named recordings under
`/var/log/sysstat` or `/var/log/sa`. It reports coverage, CPU, memory, swap,
disk, network, and pressure when those activities were recorded. Use
`--json` for all retained samples. Missing recordings, unavailable activity
fields and unsupported formats stay visible as coverage gaps. Sysstat
observations remain separate from Atop and journal boot attribution.

## Unavailable log evidence

A failed boot listing, inaccessible/failed journal read, empty unusable tail or
unreadable message bodies are presented as not assessed, rather than no faults
found. A no-match statement applies only to a readable tail that was actually
examined. Requested but unavailable searches are distinct from searches that were
not requested. Partial journal/SSH/firewall coverage prevents an overall no-fault
assessment. Findings from independently available sources remain visible with their
own scope and unchanged confidence; no permission-denial cause is guessed.

## Current processes and mount capacity

`faultlens status` and `faultlens health` include independent `processes`,
`filesystems` and `disks` sources. Readable output highlights retained examples and affected
mounts; `--details` and `--json` retain every collected row, exact counters, sampling
intervals and coverage. `--sample-seconds` also controls the short process CPU
sample. CPU is relative to one logical CPU; RSS includes shared pages and must not
be added as unique memory. A new/reused or unreadable process is not zero usage.

Mount space and inode usage are independent. Writable mounts use exact 90% review
and 95% critical thresholds; read-only mounts may be intentional. Unprobed types,
identity changes, unavailable sources and missing inode denominators stay explicit.

In `status --json`, `filesystems.raid.arrays[].filesystem_impact` lists
supported or uncertain mount paths to an array, including LVM and dm-crypt
layers. The legacy `mounts` list contains direct mount matches.
Each array's `service_impact` reports observed systemd service and mount
associations, sample coverage, and which relationships remain uncertain.
No arbitrary path, process control, repair or cleanup is accepted. These are bounded
current-namespace readings, not complete inventory or historical conclusions.
See [process and storage design](architecture/system-process-storage.md).

### List disks and backing paths

`faultlens status --json` and `faultlens health --json` include
`disks.rows[]` with the whole-disk name, capacity, model, available identity,
Linux md dependencies and mounted filesystem paths. Each link includes
its state and a reason when uncertain. See `disks.coverage.issues` for
incomplete scans. The inventory does not open device nodes or run smartctl.
Its `health` field is `not_checked`, `unsupported` or `uncertain`. Request a
current reading separately. To check all eligible disks in one run, use
[Storage → Check all disks](user-manual.md#check-all-disks) in the TUI.

### Read current health for one disk

```sh
faultlens device-health --device nvme0n1
faultlens device-health --device sda --json
```

Use the name of a direct ATA disk or a native PCIe NVMe namespace with existing
access to a trusted `smartctl`. A kernel major:minor ID can select a direct
partition, which is mapped to its whole disk. Checks started from a mount verify its original
mount ID. Checks from Storage → Disks recheck the selected disk identity before
and after the read. ATA uses the standby guard and skips the read if the power
mode cannot be checked. An unavailable reading is distinct from a device
reporting a pass. Device health is current evidence and cannot identify the
cause of a historical storage fault.

### Record disk health

```sh
faultlens record-disk-health --json
```

This explicit local write checks up to 64 listed disks one at a time using
existing permissions. It skips unsupported or ambiguous identities and
uses the same power-state guards as **Storage → Check all disks**.
The only optional flag is `--json`. Exit status 0 means at least one
new reading was saved. Check `disks_recorded`, `disks_missed`,
`disks_excluded` and `inventory` for partial coverage. Exit status 1 means
no new reading or an inventory or archive error. A completed attempt can
update the last-run summary even if every disk was skipped.

The optional [daily user timer](user-manual.md#daily-disk-recording) runs
this command. Both use the effective account's private disk history.
**Storage → Disk history → Recording** reports timer state separately
from the latest recorder attempt and actual measurements.

### Storage incidents and backup reports

The status JSON includes `filesystems.rows[].ext4` for sampled ext4 mounts.
A null reading indicates unavailable evidence. A non-null reading carries
`errors_count` and nullable first and last error times in Unix seconds.
`filesystems.raid.arrays[].consistency` reports the policy, last action,
mismatch count in sectors and assessment when the array snapshot is stable.
Zero does not certify completion.

In `faultlens investigate --json`, review these fields together.

- `raid_history.events` includes kernel check and repair starts, interruptions
  and completions. Member losses can include a `storage_assessment`.
- `storage_incidents.events` retains up to 32 recent reports with journal
  references. Preceding signals must be strictly earlier within 120 seconds
  on the same boot. A retained ext4 error count has no inferred failure time.
- `backup_evidence` lists up to 24 outcomes plus the latest reported
  completion and failure in the selected scope. Completion requires an
  explicit supported message from a backup or rclone service. A conflicting
  invocation is excluded. `restore_verified` stays false because no restore
  is attempted.

With event searches enabled, an additional bounded journal query selects
`_COMM=rclone` under the same boot and period filters. The analysis requires
a recognized executable path. Investigate substitutes fixed classifications
for rclone message bodies before retaining partitions. Other journal sources
can still contain sensitive information. Review output before sharing.

### Disk measurements before a RAID member loss

`faultlens investigate --mode now --json` includes
`raid_history.events[].pre_failure_health` for member disables and rebuilds
linked to one such event. The selected journal window determines which
events appear. The separate disk comparison looks back seven days from
`disabled_at_us`, excluding that instant and all later measurements.
The same rule applies to selected periods and previous boots.

Read `trend`, `confidence`, `reason` and `limits` together. The count covers
matching saved checks. Up to four selected samples preserve the relevant
change and latest pair. A missing trend does not imply a healthy member.
No live disk read is triggered. See the [RAID example](user-manual.md#did-the-disk-get-worse-before-it-dropped-out).

## Practical network investigation

```sh
faultlens network --network-context --sockets
faultlens network --network-context --sockets --details
faultlens network --network-context --sockets --json
faultlens investigate --mode now --network-context --sockets --search-ssh --search-firewall
faultlens investigate --mode period --since '2026-11-14T22:20:00Z' --until '2026-11-14T22:40:00Z' --search-ssh --search-firewall
```

Add --system-journal to an investigation only when accessible system logs are needed;
this grants no access. Current network context is rejected for historical modes.
The basic counter-only network/security commands remain available.

--network-context retains three independent short intervals, extended TCP and
separate IPv6 UDP coverage, numeric local addresses/link state and IPv4/IPv6 route
entries. With --sockets, it also reads permitted reported owners and bounded cgroup
service associations. ip/ss are optional feature tools; nothing is installed or
changed by collection. Readable review cards explain actual growth/queues/states,
reported peers, benign alternatives and next investigations. Peer/port fields do not
automatically establish outbound initiation, application identity or an attack.

The **Connection tracking** row shows current occupancy against the kernel's
entry limit. Its details retain all three timestamped reads. FaultLens flags
reads at or above 90% for review. The row identifies unavailable readings and
limits that changed during sampling. High occupancy alone does not establish
packet loss or explain a historical service failure.

JSON/details include `network_samples`, `network_context`, `conntrack_capacity` and `network_review`,
independent source states, every retained original row and exact references.
Historical review cards link scan-like/password-failure/UDP report patterns and
qualified recorded traffic changes to original logs and receipt-time windows.
Missing or quiet evidence is not an all-clear. No capture, probe, reputation lookup,
blocking or tuning runs. See [source boundaries and acceptance](architecture/practical-network-investigation.md).

### DNS and local resolver in Investigate

Open **DNS and local resolver** for the selected period or boot. The row shows
reported resolver faults and individual service lookup errors. Details include
the reported name, DNS server, service invocation when available, journal
records and the first check to make. Investigate searches the bounded
`systemd-resolved` journal source with the same boot, time and access options
as the other event searches. `--no-search-events` leaves only those signals
found in the retained journal tail.

FaultLens marks a local resolver relationship when a service names the local
stub and a matching fault precedes its error by at most 60 seconds in the same
boot. A reported missing name does not establish a resolver outage. The view
does not send DNS requests, establish whether the service shares the host
network namespace, or treat a quiet or incomplete journal as evidence of health.

Choose **Current resolver** in the DNS view to read resolver configuration
from a running process. With a systemd service name, FaultLens looks for a
Docker or Podman workload tied to the service by its cgroup or an exact ID
from a running launcher or monitor. It can use a guarded CID file under
`/run` when the launcher supplies one. If the launcher supplies a name or
short ID, or the full ID is absent from process groups, FaultLens can check
local runtime metadata. This optional lookup uses a trusted `curl` and the
default local Docker socket or the launcher user's default Podman socket.
The view shows the launcher reference, returned ID and PID, and how local
process evidence confirmed the PID. Without a matching cgroup, it requires
a private PID namespace and a consistent start time. If several containers
or configuration contexts fit, the result explains the ambiguity. An explicit
workload PID is still available as a fallback. The same read is available
with `faultlens investigate --resolver-context NAME.service` or
`faultlens investigate --resolver-context PID`. For a configuration-only read,
use `faultlens resolver-context --target PID`.

After a launcher exits, FaultLens can use a successful `ExecStart` from the
loaded systemd system unit. Docker Compose matching uses a direct `compose up
-d` or `compose start` command, its project or working directory, and Docker
labels for the service and Compose files. Podman Quadlet matching uses a
generated `.container` unit and the literal name in its generated command.
The container must have started during that launcher and its current PID must
be corroborated. Multiple matching replicas, reused containers, incompatible
launcher commands, pending daemon reloads and unavailable metadata stay
uncertain. The read does not execute Compose or Quadlet commands.

When a DNS report comes from a Docker Compose replica, open the report and
select **Current resolver**. FaultLens uses a full container ID from a supported
Docker journald record or a trusted journal process group. It looks for one
active system unit whose loaded direct Compose command agrees with the live
container's labels and launcher interval, then verifies the replica and reads
its current configuration. Multiple compatible units, unreadable definitions
and scan limits leave automatic selection uncertain. You can enter the service
name manually in that case. Names and short IDs alone leave the replica uncertain.
A retained journal entry can identify the historical Compose unit and invocation
if its trusted process group contains the same full container ID. FaultLens
looks for that evidence in the DNS report's boot and within the preceding
60 seconds. A Docker daemon invocation identifies the journal sender.
Conflicting associations and gaps in the retained journal leave attribution
uncertain.

The historical unit and invocation remain visible after a service or host
restart. If FaultLens cannot verify the reporting replica against its original
invocation, it tries to verify one running container from the historical unit
name's current Compose definition, launcher interval and runtime metadata.
The current invocation and resolver configuration appear separately. Multiple
current replicas or missing metadata leave the current resolver uncertain.
The current read cannot establish the DNS configuration at the time of the error.

The DNS report shows **Resolver reported at failure** when a supported
journal message names a resolver and reliably identifies the replica by full
container ID. An address of `127.0.0.11` matches Docker's embedded resolver.

**Docker upstream at failure** lists recorded failed exchanges from the native
`docker.service` journal stream for the same question and boot, within the
15 seconds before the application reported the error. A daemon record with
the full container ID supports attribution to that replica. Native Docker
records commonly omit the ID. A matching non-loopback source address and
transport can support a likely match when no competing replica fits.
Docker's client address in this log refers to its outgoing socket, so it
does not identify the application's DNS transaction. Time and question
alone leave upstream servers as candidates. Loopback addresses, competing
replicas or missing journal records can leave the upstream unknown. If the
journal records attempts to several servers, each is shown as an attempt.

When the daemon's DNS record lacks a container ID, FaultLens can use the
source IP and Docker connect events to match a Compose replica. It can replay
IP assignments saved before the container was stopped, removed or replaced.
The view shows the source address, connect time, recording time and any
retained release time used for the match. If an attempt follows the last
observation of the IP, a later capture or the current engine buffer must
still cover the attachment and its lifecycle at the time of the attempt.
Each match stays within one boot. Shared namespaces, duplicate IPs, clock
changes and gaps in the event buffer can leave the actual replica uncertain.
The IP match does not establish an individual DNS transaction.

The Debian package includes an optional systemd **user timer**. Enable it
from the same account that runs Investigate and already has access to the
local Docker socket.

```sh
systemctl --user enable --now faultlens-docker-network.timer
```

It runs every two minutes while the user manager is running. To keep the user
manager running after logout, use your system's existing login policy or
enable lingering for that account with `loginctl enable-linger USER` where
authorized. The timer can trigger after downtime, but observations begin
when capture actually runs. Disable it with
`systemctl --user disable --now faultlens-docker-network.timer`. To save a
single observation, run `faultlens record-docker-network`.

For short-lived replicas, enable the optional event watcher under the same
account. It uses the local Docker CLI and can run alongside the timer.

```sh
systemctl --user enable --now faultlens-docker-network-watch.service
```

The watcher takes an observation on Docker connect, disconnect, start and
exit events. If Docker logs the connect before its inventory contains the
endpoint, the start event can provide another chance to record it. A
container that disappears before either read can still be missed. After an
interruption, the watcher reopens the stream and checks the retained Docker
event buffer and the history saved by earlier timer and watcher recordings.
Docker retains only its latest 256 events. FaultLens can extend coverage
beyond that buffer when saved and current event slices contain identical
events within the same boot and their clocks agree. It can recover an
attachment supported by a recorded IP assignment, including a replica that
has since disappeared. Replayed disconnects or exits can also close
assignments that were already archived. Intervals without an event overlap
remain uncertain. If neither recorder retained the missing events, the
archive cannot fill the gap. Disable it with
`systemctl --user disable --now faultlens-docker-network-watch.service`.

Investigate shows the timer and watcher states, the latest run reported by
systemd, and the latest successful save for the account. It marks gaps in
the inquiry's selected time and boot scope, including gaps of more than
three minutes between observations, boot boundaries, detected clock changes
and time outside the retained observations. Investigate also counts
recovered events with confirmed IP evidence, identifies matches supported by
archived event overlap, and shows remaining intervals and individual events
whose IP could not be confirmed or saved. Each reconnect evaluates up to
256 previously unprocessed events and marks older unevaluated periods.

To retain Docker lifecycle events and IP assignments in the system journal,
enable the optional user service from the account that runs Investigate and
already has Docker access.

```sh
systemctl --user enable --now faultlens-docker-event-journal.service
```

The service records up to eight operational IP assignments when a connect
or start event can be matched to Docker's current endpoint inventory.
Investigate searches the retained journal in the selected period, boot and
journal scope. It can use a journal IP observation even when the local
FaultLens archive is missing. A journaled exit can close an earlier assignment
when the lifecycle events have exact overlap, including after a replica has
been removed. Gaps between observations, conflicting IPs, missing trigger
events and interrupted sequences leave the match uncertain. Journal retention
depends on journald's existing configuration. The unit records future
observations after activation.

If Compose replicas reuse an address, Investigate evaluates each recorded
attachment against the DNS attempt time. A corresponding disconnect or
container exit closes the earlier attachment. The DNS details show the
container ID and connect and release times when the journal supports the
match. An attempt between attachments, overlapping assignments, missing
release evidence or equal timestamps at a boundary can leave the owner
uncertain. A confirmed owner from a different replica is shown separately.

Simultaneous use of an IP on separate Docker networks can leave several
possible endpoints. When a trusted Docker resolver message supplies a full
`network-id` or `endpoint-id` (underscore forms are also accepted),
Investigate checks it against the retained attachment and shows the full
network and endpoint IDs for a verified match. The standard resolver
failure log commonly provides only the socket addresses. Without a
network or endpoint identifier for the attempt, overlapping attachments
remain uncertain and the possible endpoints are shown. Short, contradictory
or unverifiable identifiers also leave the match uncertain.

The private archive
`~/.local/state/faultlens/docker-network.json` stores IP and endpoint
identities with bounded event history. Each successful write keeps up to
seven days, 720 observations and 16 MiB, whichever limit is reached first.
A private watcher history alongside it retains up to 512 event status records.

**Historical Docker DNS settings** shows explicit DNS overrides kept in
Docker's metadata for that exact Compose replica, including a stopped
container. Its creation time must precede the DNS report. These settings
describe configured servers. They cannot establish which resolver the
application used for the failed lookup. Missing or removed metadata, an empty
override list and journal messages without an endpoint leave gaps. Today’s
process resolver file appears separately. The lookup is read-only and bounded
to four distinct retained container IDs per investigation.

FaultLens shows the process's configured nameservers and NSS hosts order.
The read uses the selected process root and checks that the process and its
namespaces stay stable. Unavailable files and unsupported paths are shown as
coverage gaps. Loopback is interpreted in the process's network namespace.
The configuration can identify a candidate such as the Docker embedded DNS
address. Application overrides, listener availability and actual upstream use
remain unverified. From a DNS journal report, the recorded server and current
configuration appear separately, even when the service invocation matches.

## Inquiry provenance and terminal review

Inquiry journal partitions/current snapshots now include additive `inquiry_context`
metadata: mode, requested window, requested/resolved optional boot filter, journal
scope and source role. A partition boot identity is not automatically a query filter;
current measurements remain collection-time evidence, not earlier incident conditions.
History summaries retain linked original example records only when references resolve.

In the terminal workspace, Signals reuses the selected inquiry, while Evidence can
pin an exact finding/source/record across unrelated tab visits and refreshes. The
CLI `security` command remains a current-counter reader. These roles introduce no
new collection, server setting, export or persisted evidence. Development version
1.1.0.dev0 combines the unreleased feature work since stable 1.0.1; release publication
is separate. See [terminal flow](architecture/coherent-investigation-flow.md).

## SSH authentication statistics

```sh
faultlens ssh --system-journal
faultlens ssh --window hour --system-journal
faultlens ssh --window day --system-journal
faultlens ssh --since '2026-01-01T00:00:00Z' --until '2026-01-02T00:00:00Z' --system-journal
faultlens ssh --window day --json
faultlens ssh --window day --details --show-evidence
```

The default is since the current kernel boot, ending at collection start. Hour/day
and explicit periods otherwise span accessible boots. `--boot-id` adds an optional
immutable filter; it grants no access. System journal selection is explicit and does
not elevate. Network → SSH authentication history offers the same window choices,
username/peer/time groups, original records and Evidence pinning.

Counts are explicit authentication reports. Invalid-user/PAM context does not add
another failed authentication. Accepted and partial methods remain separate; no
attack or complete-session verdict follows. Pagination examines accessible history
beyond the old 500-candidate tail while retaining every counted original. Limited
scans show lower bounds; unavailable totals are null, not zero. Exhausted queries
still cannot establish complete logging since boot. See [scope and bounds](architecture/ssh-statistics.md).

## Firewall and Fail2ban

```sh
faultlens firewall --system-journal
faultlens firewall --window boot --system-journal
faultlens firewall --since '2026-01-01T00:00:00Z' --until '2026-01-02T00:00:00Z' --system-journal
faultlens firewall --details --show-evidence
faultlens firewall --json
```

Network → Firewall and Fail2ban opens the same reader. The default journal window
is the last day; current rules and jail state always describe collection time.
Fixed current/previous Fail2ban file tails are separate unfiltered context with
unverified local timezone/boot, even when a UTC period is selected.

Open rules, chain defaults/links, sets, jail thresholds/actions and reported bans.
A ban can open same-address blocking expressions and related retained messages.
A Fail2ban-reported ban or matching expression does not prove a traversed packet
path, successful blocking, rule ownership or the human initiator. Full originals
remain available without masking; no action template, ban/unban, firewall write,
DNS lookup or external probe runs. Tools and sources are optional and use existing
access. See [source bounds and interpretation](architecture/firewall-fail2ban.md).

## Port accessibility (development after 1.1.0)

```sh
faultlens ports
faultlens ports --details
faultlens ports --show-evidence
faultlens ports --json
```

Network → Port accessibility loads current IPv4/IPv6 TCP listeners and unconnected
UDP bindings separately. Open a row for the exact binding, reported owner/service,
candidate addresses and actual rule examples. Policy opens compatible conditional
rules and incoming base defaults; Addresses/Routes expose local configuration.
Reported service opens the existing general service status/log reader. None of
these observations alone proves that the port is available from the Internet.

Forwarding shows DNAT/redirect declarations even without a host listener. Open the
declaration, target-policy references and any observed target sockets. Dynamic
targets, other namespaces, upstream NAT and complete packet paths can remain
unresolved. Original fields and Evidence retain exact accepted sources; capped
previews and unavailable families never become an all-clear.

External check explains a separately authorized test from an independent external
network. Confirm the public target/port first, then record source, target, family,
protocol, UTC time and result. TCP connection success establishes that observed
path/time; UDP requires a valid service-specific request and matching response.
Silence is inconclusive. Faultlens performs no external probe, DNS query, upload or
policy change. There is no historical window/boot filter for this current inquiry.
See [design, source bounds and acceptance](architecture/port-accessibility.md).

### INPUT policy corrections after 1.2.0

`faultlens ports` and Network → Port accessibility → Ports show the collected
new-flow INPUT result per binding: Allowed, Blocked, Source dependent or Unresolved,
with address/interface differences and source availability explicit. Open a row
for the assumptions, target/interface, rule/default context and original fields.
The result is separate from Internet reachability and NAT/forwarding; no probe runs.

The nft reader accepts up to 192 KiB and reports numeric reader-limit failures.
Xtables version/save queries preserve their multicall invocation name while using
the trusted canonical executable. Source coverage includes the exit code and
escaped original command errors, so failed execution and unsupported output can
be investigated separately. No access grant or firewall change is performed.


### Offline firewall simulation

Use `faultlens ports --simulate proposal.json` for a readable comparison or
add `--json` for structured results. In the TUI, open **Network → Port
accessibility → Simulate** and choose the same JSON file. The TUI uses the
retained port snapshot. Refresh it when you need a new baseline.

This example compares SSH and HTTPS from the same source and inserts a
hypothetical SSH drop before handle 5 of an existing nftables INPUT chain.
Use the family, table, chain and handle from your local **Policy** evidence.

```json
{
  "flows": [
    {"name": "SSH", "source": "198.51.100.8", "destination": "192.0.2.1", "interface": "eth0", "protocol": "tcp", "port": 22},
    {"name": "HTTPS", "source": "198.51.100.8", "destination": "192.0.2.1", "interface": "eth0", "protocol": "tcp", "port": 443}
  ],
  "edits": [
    {"op": "insert", "family": "inet", "table": "filter", "chain": "input", "before": 5,
     "rule": {"protocol": "tcp", "port": 22, "verdict": "drop"}}
  ]
}
```

An insert without `before` appends to the selected chain. Replace and delete
use `handle`; replace also takes a `rule`. Edits are evaluated in file order.
A filter rule takes TCP or UDP, a destination port and an accept, drop or reject
verdict. Optional rule fields are `source` and `destination` (numeric CIDRs
or addresses), `source_port` and `interface`. Flow addresses are numeric
host addresses. A locally initiated flow requires a source address. Other
flows can omit it, and missing ports or interfaces can leave a verdict
unknown. Each file is limited to
32 KiB, 24 flows and 24 edits.

The default flow path is `input`. Supply the numeric destination as it
appears at that hook. Use `"path": "forward"` to supply the original
destination before PREROUTING. The simulator reports the translated
destination and port, then looks up the translated address in the local
IPv4 or IPv6 route snapshot. The resulting candidate supplies the egress
interface for FORWARD and POSTROUTING. An optional `egress_interface`
overrides that interface for firewall evaluation. Details flag conflicts
with the route candidate. Proposed FORWARD rules can also match egress.

To model hairpin NAT, use a forwarded flow from an internal client to
the published address and port. Supply the client's numeric address,
source port and ingress interface, along with the DNAT and FORWARD
edits. FaultLens compares the routed backend with the captured router
interface prefixes. The flow details distinguish a shared on-link
prefix, same-interface traffic with uncertain topology, and separate
routed prefixes.

If the client and backend share a link, the backend may reply directly
to the client. The simulator shows the possible reply tuple and flags
that this would bypass reverse DNAT. In that case, use SNAT to an
address on the router's backend-facing link to bring the reply back
through the router. Changing just the source port preserves the
possible direct IP path. For separately routed networks, DNAT alone
can work when the backend already returns through this router.

An SNAT or masquerade address captured on the backend link supports the
router return path. Unknown topology, an unproven source address or
ambiguous translation leave it uncertain. The backend route remains
unverified. Use `"return_path": "same-router"` to compare the conditional
reverse translations if the reply reaches this router.

To use backend route evidence, add `backend_routing` to the forwarded
flow. Set `address` to the backend IP and paste the JSON array from the
backend's `ip -j -4 route show table all` or
`ip -j -6 route show table all` into `routes`. Optionally paste the
matching `ip -j -4 rule show` or `ip -j -6 rule show` array into
`rules`. With routes alone, the simulator shows the lookup under
assumed standard table order. An optional `mark` describes the packet
mark at the backend lookup.

The snapshot is used when its IP matches the translated backend. The
lookup uses the reply destination and port as seen by the backend,
including any source translation. The details show the selected
backend route and whether its IP next hop is the client or a captured
address of this router on the backend link. Another gateway, an
unresolved policy selector, or ambiguous next hops leave the path
uncertain. A backend route that selects the client directly takes
precedence over the hypothetical reverse translation through this router.

Add the JSON array from the backend's `ip -j -4 neigh show` or
`ip -j -6 neigh show` to `backend_routing.neighbors` to check the
link-layer next hop. FaultLens matches the selected next-hop IP and
backend device against ARP or NDP. It compares the MAC with the
captured MAC on the router's backend-facing interface and with an
independently known client MAC if supplied as `backend_routing.client_mac`.
A client IP resolving to the router MAC is consistent with proxy ARP
or proxy NDP and supports return through the router.

Reachable and permanent records provide address-mapping evidence at
capture time. Missing, stale, conflicted or unresolved records leave
the recipient uncertain. With routes alone, FaultLens shows the IP
next hop and marks link-layer evidence as unavailable. A neighbor
record leaves live reachability and reply delivery unverified.

FaultLens also reads the router's local proxy neighbor table and kernel
proxy settings. Hairpin details show whether the kernel can reply on
behalf of the preserved client IP on the backend-facing link. For IPv4,
the model checks forwarding and the route used for an ARP request
from the translated backend address. Ordinary proxy ARP uses a route
through a different interface, with medium restrictions. An explicit
proxy ARP entry can also allow that cross-interface case. A reply
back on the same interface needs `proxy_arp_pvlan`. For IPv6, proxy NDP
needs enabled IPv6, forwarding, an effective `proxy_ndp` setting, and
an entry for the client on that link.

Eligible configuration describes a possible kernel response. The
backend neighbor snapshot shows which MAC the backend selected at capture
time. Missing settings, unresolved ARP routing, and entries without
interface evidence can leave proxy eligibility uncertain. Other
proxy implementations and live solicitation results remain unverified.

When the routed interfaces belong to a captured bridge, the hairpin
details also assess direct switching. FaultLens looks up the original
client IP on the ingress interface and the translated backend IP on
the selected egress interface in the router's ARP or NDP table.
A unique reachable or permanent neighbor entry can identify each MAC.
Missing, stale, proxy, conflicting or router-owned entries leave the
automatic lookup uncertain.

If you have independently verified MAC addresses, add either or both
to the forwarded flow with
`"layer2": {"client_mac": "02:00:00:00:00:08", "backend_mac": "02:00:00:00:00:20"}`.
The bridge check can reuse `backend_routing.client_mac` when
`layer2.client_mac` is omitted. A supplied MAC can fill a gap in the
router evidence. A disagreement with a usable router entry leaves
the affected endpoint uncertain.

FaultLens reads the router's detailed links, bridge ports, VLAN memberships
and forwarding database. The **direct bridge path** shows the matched ports
and VLANs. Two isolated ports or two different filtered VLANs block direct
switching through that bridge. If the backend route points toward the client
in that case, the reply path becomes uncertain until there is evidence of a
different path. Missing or conflicting port evidence, shared upstream ports
and unsupported VLAN arrangements also leave the bridge path uncertain.
Permitted switching describes the captured bridge rules. Neighbor resolution,
switching outside the router, and actual delivery remain unverified.

On a VLAN-filtering bridge, the flow details show each port's PVID,
the modeled ingress framing, and whether the bridge sends that VLAN
tagged or untagged toward the endpoint. Untagged ingress uses the port's
PVID. An access port with a single matching untagged VLAN is modeled
with an untagged endpoint. On a trunk, a dynamically learned FDB entry
outside the port's PVID supports tagged ingress on that VLAN. This also
applies to a port without a PVID. If the learned VLAN matches the PVID,
both tagged and untagged frames can produce the same FDB entry. Static
or externally learned entries leave ingress tagging uncertain. When
inferred ingress differs from the port's egress framing, whether the
endpoint accepts the return traffic remains uncertain.

To supply framing for a tagged backend on VLAN 10 and an untagged client, add
`"layer2": {"client_tag": "untagged", "backend_tag": 10}` to the flow.
Each value describes the framing the endpoint sends and expects to
receive on its bridge port. The router can still look up the MAC
addresses automatically. The simulation checks both directions for
that framing. Switching outside the captured bridge remains unverified.

This proposal adds a published SSH port and permits its translated flow.
The example assumes existing `inet nat prerouting` and `inet filter
forward` base chains.

```json
{
  "flows": [
    {"name": "Published SSH", "source": "198.51.100.8", "destination": "192.0.2.1",
     "path": "forward", "interface": "eth0", "egress_interface": "lan0",
     "protocol": "tcp", "port": 2222}
  ],
  "edits": [
    {"op": "insert", "family": "inet", "table": "nat", "chain": "prerouting",
     "rule": {"protocol": "tcp", "port": 2222, "verdict": "dnat",
              "to": {"address": "10.20.0.5", "port": 22}}},
    {"op": "insert", "family": "inet", "table": "filter", "chain": "forward",
     "rule": {"protocol": "tcp", "destination": "10.20.0.5", "port": 22,
              "egress_interface": "lan0", "verdict": "accept"}}
  ]
}
```

DNAT and SNAT support a literal address and port, or either field on its
own. For source translation, use an existing POSTROUTING NAT chain and
either `"verdict": "snat", "to": {"address": "10.20.0.1"}` or
`"verdict": "masquerade"` in the rule. Masquerade uses a single usable
captured address of the selected egress interface and IP family.
Automatic translated source ports remain unknown. Multiple base chains
at a NAT stage, dynamic targets and unresolved matches can leave the
outcome unknown.

To model a reply, add `"return_path": "same-router"` and an original
`source_port` to the flow. The model assumes the reply crosses the same
router and conntrack entry. It looks up the original client address
after reversing SNAT, independently of the outbound lookup, and uses the
candidate in the established-state FORWARD check. A candidate on a
different interface from the request ingress is marked as possible
asymmetry. INPUT scenarios show the local reply route candidate when a
client address is supplied and can model the local reply through OUTPUT
and POSTROUTING.

Use `"path": "output"` for a connection initiated on this host.
Supply the numeric local `source`, remote `destination`, protocol and
destination port. Set `mark` to model the packet mark at the first lookup.
The simulator shows any OUTPUT reroute and the packet tuple after
POSTROUTING, including supported SNAT or masquerade. A `dnat` edit can
target an existing OUTPUT NAT chain. Changing the destination address
triggers a lookup using the translated destination and the packet mark
at that point. A port-only translation retains the IP route at the DNAT
step. Later OUTPUT route chains can still trigger a lookup.

For the hypothetical reply, add `source_port` and
`"return_path": "same-router"`. In an OUTPUT scenario this means the
reply reaches the same host and conntrack entry. The optional
`interface` and `reply_mark` describe the reply at PREROUTING. The
simulator does not infer a reply ingress from the outbound interface.
It reverses source NAT in PREROUTING and checks the policy route for
local delivery using the backend as the reply source. For a reply
arriving from a remote OUTPUT-DNAT backend, INPUT filters before
priority 100 still see the backend address and port. Reverse DNAT at priority 100 restores
the original peer for later INPUT filters. Details show the arriving
tuple, the tuple at INPUT, and the tuple after reverse DNAT when each
stage is established. Ambiguous chain order or unsupported targets can
leave the simulation uncertain.

For REDIRECT, use `"verdict": "redirect"` in an existing OUTPUT or
PREROUTING NAT chain, with an optional `"to": {"port": 8080}`.
OUTPUT selects `127.0.0.1` or `::1`. PREROUTING requires an explicit
ingress interface and one suitable captured address. A translated local
route directs the packet to INPUT. For locally generated traffic, the
simulator follows the packet through POSTROUTING and loopback
PREROUTING before evaluating INPUT. A locally generated service reply
restores the original peer in POSTROUTING. When the client is also
local, the reply then goes through loopback to the client's INPUT.

For SNAT on a locally initiated loopback path, the modeled service
receives the translated source address and port. This can be combined
with OUTPUT REDIRECT or DNAT to a local destination. Under the tracked
reply assumption, reverse SNAT in OUTPUT restores the client address
and port. An address change triggers another route lookup. Reverse
destination translation in POSTROUTING then restores the original peer
when the request used REDIRECT or DNAT.

Multiple possible ingress addresses, host-dependent inbound loopback
delivery, dynamic NAT targets and unknown source-port allocation can
leave the result uncertain. MASQUERADE requires one usable captured
egress address. A local INPUT verdict describes delivery through the
modeled firewall. Listener health and application responses remain
unverified.

The simulator reads `ip -j -4 rule show` and `ip -j -6 rule show` and
evaluates rules in priority order for each direction. It matches source
and destination prefixes, ingress interface, IP protocol and port
ranges against the packet at route lookup. It continues after an empty
lookup, a throw route or a suppressed prefix. Details show the matched
rule priority, table and next hop when available.

An earlier rule with unresolved selectors, such as a packet mark or VRF,
can leave the route uncertain. Unsupported actions, ambiguous next hops
and unavailable snapshots also leave gaps. A firewall verdict can still
be evaluated when it does not depend on an unresolved interface.
A local candidate does not verify the remote path, conntrack state or
end-to-end reachability.

Use optional `mark` and `reply_mark` fields to specify initial packet
marks. For a forwarded flow these are the marks at PREROUTING in each
direction. For an INPUT flow, `mark` is the mark at INPUT and
`reply_mark` is the mark at the initial local reply route lookup.
Values are unsigned 32-bit numbers or hexadecimal strings such as
`"0x20"`. Omitted values are unknown. Use `0` for an unmarked packet.
An INPUT tuple supplies no evidence of earlier conntrack marking. A
supported INPUT rule can establish the mark used by the local reply.

Supported nftables filter and OUTPUT route chains can set literal marks,
copy between packet and conntrack marks, and apply supported bitwise
operations. Use `"verdict": "set_mark"` or `"verdict": "set_ct_mark"`
with a `mark` value when editing a supported chain. Values `"packet"`
and `"conntrack"` copy the corresponding mark.

FORWARD and POSTROUTING changes happen after route lookup. An assignment
to the connection mark there can still affect the reply route if a
supported rule restores it onto the reply packet before lookup. On local
replies, changing the packet mark in an accepting OUTPUT `type route`
chain can trigger a fresh lookup. OUTPUT filter chains preserve the
selected route even when they change the mark on the packet.

Details show the original lookup, any modeled OUTPUT reroute and marks
changed by later hooks. Dynamic assignments, uncertain rule ordering
and independent legacy marking can leave marks or routes unresolved.
The proposal stays in memory and no test traffic is sent.


Use `faultlens investigate --save-summary ./incident.txt` to save a concise
local summary containing the scope, findings, next check and coverage gaps.
The command creates a private file and refuses to overwrite an existing path.
Original records remain available through the normal evidence views.
