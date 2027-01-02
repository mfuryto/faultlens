# Root cause analysis and development plan

## FaultLens 1.6.0 · locked release plan

Scope approved for the Storage and RAID release. Complete these phases in
order. New feature requests go to the backlog after 1.6.0.

1. **RAID consistency.** Report mismatches, active or interrupted checks,
   missing slots and the limits of previous-check evidence. Keep membership,
   redundancy and data consistency separate.
2. **Filesystem health.** Cover ext4 errors, journal failures, corruption
   signals and read-only remounts. Distinguish retained reports from the
   current mount state.
3. **Cause assessment.** Compare media, storage link or controller faults
   and possible kernel or driver involvement. Explain identity, timing and
   missing evidence.
4. **Backup and operator action.** Show documented backup outcomes including
   rclone. Distinguish transfer success from verification. Provide read-only
   next checks for affected storage.
5. **Finish and qualify.** Review the terminal workflow, documentation and
   simulated regressions. Check the dependency lock, security baseline,
   Debian 12 and Ubuntu 24.04/26.04 packages. Build a 1.6.0-rc1 test package,
   fix confirmed defects only, then publish 1.6.0 from verified main.

Stop after publication and branch synchronization. Hardware RAID, additional
filesystem families, external notifications, automated repairs and additional
vendor-specific attributes are outside this release. The wider roadmap below
describes later development and historical reviews.

## Historical review · 1.2.2

This review covers published FaultLens 1.2.2, GitHub main `3d0235bf4c0e91316332c7f4f23a8b4f8ecc7588`, reviewed 2026-12-09. This is a proposal for owner approval. [Changelog](../CHANGELOG.md) · [Release qualification](release-readiness.md) · [Delivery history](delivery-plan.md) · [GitHub releases](https://github.com/mfuryto/faultlens/releases/tag/v1.2.2)

The current product explains individual observations and exposes their original evidence. It generally leaves the underlying cause Unknown. It can establish that an OOM kill, failed start job or kernel panic was reported, but it cannot normally explain whether those events belong to one incident, which component failed first, or what evidence would distinguish plausible causes. The immediate work is to repair historical scope and evidence ordering, then build correlation over the existing data before adding readers.

## FaultLens 1.5.0-rc1 closeout

1. Check retained Docker IP attribution with real Docker evidence where possible.
   Cover IP reuse, conflicting network identities, and missing history. Record
   which cases use saved fixtures and which use a running engine.
2. Walk through Investigate for OOM, blocked storage, service restart, firewall,
   and DNS. Check that the finding, its confidence, and the first useful check
   are easy to find. Fix concrete defects in these paths and rerun regressions.
3. Build one reproducible `.deb` candidate. Verify fresh installation and
   upgrade from 1.4.2 in disposable test environments. Record the package hash,
   test results, and any gaps that need a field test.

Stop when the candidate and its test results are available. Publication and
further features are separate decisions.

### Verification for 1.5.0-rc1

- Investigate walkthroughs covered OOM, blocked storage, service restart,
  a documented firewall change and drop, and a DNS failure. The DNS-only view
  now offers the first recommended check with its attribution uncertainty.
- Docker Engine 29.1.3 supplied real endpoint inventory and lifecycle events.
  Replay attributed a reused IP to the old replica before removal and to its
  replacement after attachment. Removing retained history made attribution
  uncertain. Docker's default IPAM rejected overlapping bridge subnets, so
  the same-IP, separate-network cases were verified with regression fixtures.
- The source suite ran 1,376 tests with 1,374 passing and two opt-in eBPF cases
  skipped. The installed checks confirmed that both trace cases are included
  and report unavailable tracing in the qualification containers.
- Two independent builds of `faultlens_1.5.0~rc1_all.deb` matched byte for byte.
  SHA-256 is `4fb393cd78a5fbf576003d33f90f0e4d702fbe5363f45825c0445c23f1f2202c`.
- Fresh installation and offline upgrade from the published 1.4.2 package
  passed on Debian 12 and Ubuntu 24.04. Non-root CLI and TUI checks, resource
  budgets, and preservation of user preferences and files also passed.

## Historical follow-up after 1.5.0

1. Validate one real investigation on the operator's server. Check whether the
   observed fault, confidence, and first action are clear at normal terminal
   size. For a Docker DNS incident, check whether the retained evidence identifies
   the replica or clearly explains why it cannot.
2. Reproduce and fix any issue that gives a wrong attribution, hides uncertainty,
   or makes a recommended check hard to act on. Add a regression test for each
   confirmed fix. Preserve existing coverage when recording history is absent.
3. Build a 1.5.1 candidate only if those checks call for a fix. Stop after recording
   the verification results. Further sources and correlations require a separate
   decision tied to a concrete incident that FaultLens cannot explain.

## Storage roadmap and scope beyond 1.6.0

**1.6.0 scope.** The [Storage tab](user-manual.md#check-storage-and-raid)
next to Network shows whole disks, Linux md arrays, redundancy, rebuilds
and capacity warnings. The disk list follows mounted filesystem paths and
supports explicit SMART and NVMe checks on one or all verified native devices.
[Check all disks](user-manual.md#check-all-disks) prioritizes warnings and
measurements needing review and separates unresolved reads from reported
passes. [Disk history](user-manual.md#disk-history) compares explicitly saved
SMART and NVMe measurements, distinguishes rising error counts from wear
and shows identity and sampling limits. The optional [daily disk recorder](user-manual.md#daily-disk-recording)
adds per-disk coverage, last-run status and dated gaps. Storage links arrays to current
mounts and possible service use.
Investigate [compares saved disk measurements before a member loss](user-manual.md#did-the-disk-get-worse-before-it-dropped-out)
and keeps current disk health separate. The broader work below
includes further disk, filesystem and backup checks. The locked plan at
the top defines the release boundary. Detailed vendor attributes, UPS events,
cron script inspection and guided repair actions remain outside 1.6.0.

1. **Storage inventory.** Discover HDDs, SSDs and NVMe drives, SATA, SAS, NVMe
   and USB connections, controllers and drivers. Map partitions, filesystems,
   mounts and supported service dependencies. Use serial numbers, WWNs and
   `/dev/disk/by-id` to reconcile identity across reboots. Discover Linux
   software RAID and record each array's level, layout, UUID, capacity and
   active, missing, failed and spare members.
2. **Linux software RAID.** Start with mdadm and RAID 0, 1, 4, 5, 6 and 10.
   Report normal, degraded and inactive arrays, remaining redundancy and the
   risk of another failure. Check physically present but absent members,
   superblocks, event counters, prior membership and stale metadata. Report
   recovery, resync, check, repair and reshape, including speed, progress, ETA
   and evidence of stalls or unexpectedly slow progress. Interpret bitmap and
   consistency history separately from physical disk and filesystem health.
   A nonzero `mismatch_cnt` flags a consistency discrepancy with user-data
   impact still unknown.
3. **Physical disk and filesystem health.** Extend the existing SMART/NVMe
   view with vendor-specific attributes, smartctl exit bitmasks, allocation
   and media errors, communication errors, timeouts, temperatures, uptime,
   self-test history, SSD wear, reserve and write volume. Compare retained
   history where available. Evaluate SMART PASSED together with the other
   evidence. Start filesystem analysis with ext4 journal, metadata, read-only
   remounts, last check, capacity, inodes and current versus historical errors.
4. **Incident analysis and backup evidence.** Correlate retained storage and
   service events with kernel and driver changes, controller and link faults,
   IOMMU/DMAR/DMA errors, disk timeouts, disappearing RAID members, corruption,
   restarts and NUT/UPS reports. Show observed facts, likely causes, competing
   explanations and uncertainty. Review local cron and systemd backup jobs
   and logs, starting with rclone. Identify authentication or transfer
   failures, scripts that hide failure status and the last documented
   success. Record successful transfer, verified backup and RAID redundancy
   as distinct facts. Exclude authentication tokens from collection and output.
5. **Storage Health view and recovery guidance.** Show arrays, members,
   redundancy, progress and ETA, disk and filesystem evidence, backup status,
   risks and next actions. Use **Healthy**, **Warning**, **Critical** and
   **Unknown** in the TUI and preserve machine-readable JSON. Give operators
   a contextual plan for investigating missing members, checking membership,
   rejoining or replacing disks, monitoring rebuilds, and verifying
   consistency, disk health, offline filesystems and backups. Each step
   records its rationale, prerequisites, risks, operator commands, expected
   result and checkpoint. Base repair advice on corroborating evidence.

**Read-only collection** — Review `/proc/mdstat`, md and block sysfs,
`/dev/disk/by-id`, exported mdadm detail and examine output, `smartctl -j -x`,
`lsblk --json`, `findmnt --json`, `tune2fs -l`, the journal, `lspci` and
`/proc/cmdline`. Bound reads and report missing tools, permissions, timeouts
and incomplete evidence as gaps. The first implementation is diagnostic.
Operators retain control of self-tests, RAID assembly and membership, disk
writes, RAID and filesystem repairs, kernel settings and reboots. Any later
administration capability needs separate approval, validated target identity,
privilege checks and an audit log.

**Acceptance before release** — Use simulated data for healthy and degraded
four-disk RAID10, a physically present missing member, stale event counters,
variable rebuild speeds, consistency mismatches, SMART PASSED with ATA errors,
kernel upgrades followed by DMAR and I/O errors, subsequent ext4 corruption,
historical-only ext4 errors, revoked rclone access, hidden backup failures and
device renaming across boots. Keep tests isolated from real disks and arrays.
Document the rules and limitations, update the README and user manual, and
complete security review and regression tests before release.

**Later scope** — XFS, Btrfs and ZFS filesystem analysis, ZFS and Btrfs arrays,
hardware RAID including HPE Smart Array, Dell PERC and LSI/Broadcom MegaRAID,
scheduled checks, status-change alerts and guided administration.

## Capability inventory

**Verified** means implemented and verified for the stated contract by the cited automated tests. **Insufficiently verified** means a path exists with missing end-to-end or failure-case verification. **Partial** means the wider requested capability is incomplete. **Missing**, **Excluded** and **Unavailable** respectively identify an absent implementation, an intentional product boundary and a conclusion that requires independent evidence.

| Capability | Status | Implementation and verification |
| --- | --- | --- |
| Current Linux resources and failed services | Verified | [collectors.status](../faultlens/collectors.py), [system_resources.attach](../faultlens/system_resources.py), [processes.compare](../faultlens/processes.py), [filesystems.capacity](../faultlens/filesystems.py), [health.collect](../faultlens/health.py). Host CPU/load, memory/swap capacity, cumulative disk/network counters, bounded process CPU/RSS, per-mount bytes and inodes, and current manager failures. [Foundation](../tests/test_foundation.py), [system resources](../tests/test_system_resources.py), [current overview](../tests/test_current_overview.py). |
| Time-windowed journal, boot identity and evidence limits | Verified | [workflows.partition / collect](../faultlens/workflows.py), [read_journal_window](../faultlens/commands.py), [journal.entries](../faultlens/journal.py). Inclusive receipt time, optional immutable boot filter, cap/sentinel handling, separate boot partitions and no widened fallback after failed boot resolution. Current snapshots occur only in Problems now and are labeled separately. [Problem workflows](../tests/test_problem_workflows.py), [journal window](../tests/test_journal_window.py), [boot identity](../tests/test_boot_identity.py). Cap selection and targeted-query overlap leave gaps noted below. |
| Local reconstructions and incident history | Partial | [describe / timeline](../faultlens/reconstruction.py) preserve monotonic boot-local ordering and expose ties, clock mapping changes and quiet intervals. [overview.incidents](../faultlens/overview.py) presents bounded recent-boot report counts, not recurring incident signatures. A shutdown request or last visible record leaves the outcome Unknown. [Reconstruction](../tests/test_reconstruction.py), [overview](../tests/test_incident_overview.py), [journal loss](../tests/test_journal_loss.py). |
| One-unit historical journal | Partial | [service.collect / records](../faultlens/service.py) reads up to 200 system-journal unit records. 1.2.2 added selected periods across boots, with live manager properties kept separate. [Service diagnostics](../faultlens/service_diagnostics.py) explains results, reported invocation associations and messages. The broader lifecycle and boot-filter handoff are incomplete. [Service CLI](../tests/test_service.py), [service TUI](../tests/test_service_ui.py), [service diagnostics](../tests/test_service_diagnostics.py). |
| Atop replay and resources | Verified for explicit one-boot technical `diagnose`. Insufficiently verified and defective for single-partition `investigate` | [atop.attach](../faultlens/atop.py), [resource_history.normalize](../faultlens/resource_history.py), [recordings](../faultlens/recordings.py). Basic samples include CPU including steal/iowait, memory/swap snapshots and load. Extended samples carry reported disk, network and process data. One explicit date/file, a two-hour window centered on the last visible journal receipt, and overlap only when clock mapping is suitable. [Atop CPU](../tests/test_atop_cpu.py), [extended replay](../tests/test_atop_extended.py), [multi-boot refusal](../tests/test_problem_workflows.py). |
| Kernel, manager and crash reporting | Partial | [incidents.analyze](../faultlens/incidents.py) recognizes specific OOM, panic, I/O, ext4, overlay, watchdog and hung-task reports, systemd failed starts/shutdown requests, and explicit journal loss. [event_search.search](../faultlens/event_search.py) adds bounded targeted queries. [pstore](../faultlens/pstore.py) and [archive](../faultlens/pstore_archive.py) report possible panic signatures independently of a journal boot. [Incidents](../tests/test_incidents.py), [stall rules](../tests/test_stall_rules.py), [event searches](../tests/test_event_search.py), [pstore](../tests/test_pstore_admin.py). |
| Evidence links and uncertainty | Verified within a retained report. Partial across reports. | [evidence_links.resolve](../faultlens/evidence_links.py) checks source ownership, identity and unique references, and avoids timestamp-only substitution. Cross-query copies are not canonicalized for investigation-wide assessment. [Evidence links](../tests/test_evidence_links.py), [investigation context](../tests/test_investigation_context.py), [UI evidence](../tests/test_investigation_flow_ui.py). |
| Current network diagnosis | Verified for observations. Partial for system-wide attribution. | [network.collect](../faultlens/network.py), [network_sampling.practical](../faultlens/network_sampling.py), [network_review.live](../faultlens/network_review.py) and [network_context.collect](../faultlens/network_context.py) expose traffic, interface drops/errors, TCP retransmits/resets, UDP errors, listener backlog, reported socket owners, addresses and routing entries. Three short intervals and one socket snapshot cannot establish sustained load or service impact. [Network investigation](../tests/test_network_investigation.py), [sockets](../tests/test_sockets.py). |
| SSH, firewall and port evidence | Verified for supported local observations. Partial for historical disruption. | [ssh_statistics](../faultlens/ssh_statistics.py), [firewall_state](../faultlens/firewall_state.py), [ports](../faultlens/ports.py), [port_policy](../faultlens/port_policy.py), [security_analysis](../faultlens/security_analysis.py). Paged SSH counts, retained firewall/Fail2ban evidence, supported local INPUT/forwarding context, port binding and conditional assessments. Supported firewall/SSH patterns are possible indicators, never verified attacks. Current rules cannot establish past policy or remote connectivity. [SSH statistics](../tests/test_ssh_statistics.py), [firewall state](../tests/test_firewall_state.py), [port INPUT](../tests/test_input_policy.py), [security analysis](../tests/test_security_analysis.py). |
| Baselines and recurring faults | Partial | [traffic_indicators](../faultlens/security_analysis.py) compares eligible Atop interface/protocol rates with the median of five contiguous preceding samples, with minimum rates and a multiplier. Gaps and resets break comparisons. No corresponding CPU, memory, swap, disk latency, per-process, comparable workload or service-restart baseline. History reports counts by boot, not recurrence of independent incidents. [Security analysis](../tests/test_security_analysis.py), [gapped recordings](../tests/test_network_investigation.py), [incident overview](../tests/test_incident_overview.py). |
| System-wide hypothesis evaluation | Missing | [workflows.story](../faultlens/workflows.py) summarizes titles, live review counts, gaps and follow-up. [candidate_review.explain](../faultlens/candidate_review.py) explains individual matches. Network cards supply alternatives. None evaluate competing causal chains with supporting/contradicting evidence and impact or recovery. [Workflow tests](../tests/test_problem_workflows.py) verify coverage, conservative language and scope, not an inference engine. |
| Software and configuration change history | Bounded dpkg action history and same-invocation systemd start/failure sequences are available in Investigate | [System changes](../faultlens/system_changes.py) retains original references and reports source coverage. APT transaction results, unattended-upgrade reports and explicit terminal-to-journal service links are available, along with systemd reload jobs, manager reloads and reported unit configuration issues. Bounded auditd and etckeeper path history can be linked through an exact systemd diagnostic and an ordered service failure. Local Docker and Podman lifecycle reports can be linked to service failures through explicit journal identity. Kernel package history is separate from boot releases and supported driver/firmware runtime reports. Exact boot and component evidence can link a runtime observation to a kernel panic, NVIDIA Xid or iwlwifi microcode report. Other historical configuration sources and additional driver and firmware formats remain open. Current config, file mtime and package installation do not identify a historic effective change, actor or cause. |
| Readiness and retention | Partial | [preservation.assess](../faultlens/preservation.py), [LinuxSources.recording_inventory](../faultlens/linux.py), [coverage](../faultlens/coverage.py), [pstore](../faultlens/pstore.py). Explicit configured journald values, accessible boots, capacity/retention hints, Atop inventory/gaps and sampling hints, crash sources, and unavailable/truncated outcomes. No per-inquiry coverage checklist across all sources and no Sysstat inventory. A file's existence is not proof of readable samples. [Preservation](../tests/test_preservation.py), [crash coverage](../tests/test_coverage_pstore.py), [journal scope](../tests/test_journal_scope.py). |
| CLI/TUI incident workflow and export | Partial. Dedicated export is proposed. | [workflows.render](../faultlens/workflows.py), [workspace.page_table](../faultlens/workspace.py), [investigation.finding_detail](../faultlens/investigation.py) and [terminal guide](tui.md). Investigate, Signals, Evidence, original records and `--json` answer “what” and “when” by source. They lack a unified explanation, affected-component timeline, compared alternatives and prioritized discriminating next step. CLI JSON to stdout and interactive copy exist. Dedicated report saving, packaging and sharing do not. [PTY](../tests/test_textual_pty.py), [workspace](../tests/test_textual_workspace.py), [investigation flow](../tests/test_investigation_flow_ui.py). |
| Scope boundaries | Excluded or unavailable | No daemon, cloud/telemetry, automatic repair, privilege escalation, external network probes, packet capture or hardware self-tests. The local HTTP check requires an explicit request to a loopback endpoint. Upstream provider events, absent prior samples, overwritten history, loss during a hard freeze, unrecorded changes, actual actor identity, and exact reboot cause without corroboration are technically unavailable. See [contribution policy](../CONTRIBUTING.md), [architecture](security/architecture.md) and [readiness guidance](readable-results.md). |

## Confirmed defects and diagnostic risks

### P0 · Investigation can fail entirely when Atop is requested

[workflows.collect](../faultlens/workflows.py) calls `attach(child, atop_date, runner, extended=...)` for exactly one interpreted boot partition. [atop.attach](../faultlens/atop.py) requires `(data, records, runner, date)`. [incidents.diagnose](../faultlens/incidents.py) invokes it with parsed records correctly, which explains why the technical reader tests pass. [test_problem_workflows](../tests/test_problem_workflows.py) exercises the multi-boot decline branch rather than the single-partition call. Reproduced as `TypeError: attach() missing 1 required positional argument: 'date'`. A dated optional source can suppress the whole report, including usable journal evidence. Repair the handoff using the already validated selected boot records, with no extra journal query or fabricated identity.

### P0 · A backward clock step can reverse same-boot unit records

[service.records](../faultlens/service.py) validates and sorts each boot through [journal.entries](../faultlens/journal.py), then sorts the merged period solely by receipt wall clock. Within one boot, a later monotonic event with an earlier wall timestamp appears first. [Service tests](../tests/test_service.py) cover normal cross-boot periods but not reversed clock mappings. [RecordsDialog and service navigation](../faultlens/textual_app.py) use report order for neighboring evidence. The reversal can put a restart before its preceding failure or change the retained set at the cap. Separate the bounded native retention selection, boot-local chronology, and cross-boot wall-clock presentation. Label ties and clock reversals explicitly.

Reproduce both with the checked-in synthetic fixtures from the project root.

```sh
.venv/bin/python - <<'PY'
import json
from faultlens.service import records
from faultlens.workflows import collect
from tests.test_problem_workflows import END, START, Runner, event
from tests.test_service import journal_record

try:
    collect(Runner([event()]), mode='period', since_us=START,
            until_us=END, atop_date='20260101')
except TypeError as error:
    print(error)

first = journal_record('Earlier monotonic', 0)
second = journal_record('Later monotonic', 1)
first['__REALTIME_TIMESTAMP'] = str(START + 2)
second['__REALTIME_TIMESTAMP'] = str(START + 1)
retained, _, _ = records('\n'.join(map(json.dumps, (first, second))),
                         'apparmor.service', since_us=START, until_us=END)
print([record['message'] for record in retained])
# 1.2.2 prints ['Later monotonic', 'Earlier monotonic'].
PY
```

### P1 · Evidence scope is incomplete or can change across a follow-up

- **Service scope.** [ServiceDialog.on_mount / load_service](../faultlens/textual_app.py) copies the current settings' period only. [collect_service](../faultlens/ui_collection.py) and [read_service_journal](../faultlens/commands.py) accept neither the resolved boot nor the originating inquiry context. Before restart and stale evidence follow-ups can open a current-boot or differently dated unit view. The system-only unit source can also differ from the inquiry's visible journal. Existing [service UI coverage](../tests/test_service_ui.py) proves dates survive open/refresh. In a synthetic `run_test` session, open `ServiceDialog` with an injected service collector, an explicit boot selector and both period boundaries. The collector received only `since_us` and `until_us`. Switching the app to Before restart with the same selector produced empty collector options and therefore the current-boot default. Bind the follow-up to its originating effective window and immutable filter, disclose the system-only source, and explicitly label any operator-selected wider scope.
- **Boot retention.** [workflows.collect](../faultlens/workflows.py) sorts boot IDs lexicographically and interprets the first seven independent of incident relevance. With eight synthetic boot identities, the significant event can be in the eighth. Omitted raw partitions and counts are retained, which prevents a silent coverage claim. Add a selection rationale, omitted boot scopes and a direct filtered follow-up. Existing [global-cap tests](../tests/test_problem_workflows.py) verify the count, not incident-oriented selection.
- **Double-count risk.** The same synthetic OOM record in the main tail and kernel warnings yields two `kernel.oom` entries with the same boot and cursor hash. [finding_groups](../faultlens/presentation.py) groups by source and rule, and [story](../faultlens/workflows.py) deduplicates display titles only. This is duplicate source presentation, not a demonstrated false cause in 1.2.2. A future hypothesis must count one canonical record, keep both provenance paths, and leave cursor-less copies unresolved unless identity is independently proven. The same caution applies to nftables/xtables compatibility views, derived reports, virtual device layers and mirrored pstore fragments.
- **Unit identity and lifecycle.** [EVENT_FILTERS](../faultlens/commands.py) targets failed starts and shutdown requests, while the generic journal response lacks the structured unit, invocation and job-result fields used by the separate service reader. Supply a period with two units and simultaneous OOM and failed-start records. The summary can list both report types, but no rule matches a killed process/cgroup to a unit invocation or derives its restart sequence. Retain validated identity fields where available, with PID reuse, manager messages and scope limits considered. [Event tests](../tests/test_event_search.py) and [service tests](../tests/test_service.py) exercise separate source paths.
- **Atop incident alignment.** Even after the call fix, [atop.attach](../faultlens/atop.py) takes one explicit date and replays around the last retained tail entry. Early events in a long window, windows spanning midnight, absent tail with available targeted records, and multiple boots can leave relevant samples out. Existing [Atop tests](../tests/test_atop.py) cover overlap/read errors, not bounded incident-aligned replay across file boundaries. Preserve ambiguous clock and recording host/boot handling and do not place a sample on a different boot's monotonic timeline.

## Proposed analysis model

Add a bounded analysis pass over existing reports. Normalize canonical evidence identity, component and namespace, boot ID, receipt and monotonic timestamps, observation time or sample interval, units and evidence references. Keep independently timestamped change records and current snapshots explicitly scoped. Use bounded per-component indexes and stable ordering. Avoid all-pairs joins. Retain original references and make count, byte, time and cancellation limits visible.

Represent an initiating event, candidate underlying cause, contributing pressure, degradation, cascade, symptom, consequence, recovery or unrelated event only when the corresponding role has supporting observations. In a same-boot OOM example, the kill is an observed event, an invocation exit is an observed consequence if identity matches, and prior pressure is a potential contributor if a valid overlapping sample exists. A low unrelated host pressure sample does not contradict a tight container limit. For storage, a matched device and blocked task path are stronger than simultaneous I/O errors and stalls elsewhere. Keep events without a supported relationship unlinked.

Each candidate should expose affected components, relevant timestamps/scope, supporting references, contradictory references, missing evidence, a justified qualitative assessment and the next check most likely to distinguish it from an alternative. Use **Observed** for the underlying report or measurement, **Supported** only for a specific relationship backed by identity and mechanism, **Possible** for incomplete explanations and **Unknown** when evidence cannot distinguish alternatives. Temporal proximity can select evidence for review but cannot upgrade a causal claim. A quiet overlapping sample is not a contradiction when brief spikes could be averaged out, or when sampling, boot or namespace differs. Preserve deterministic output and provenance in CLI JSON and use the existing Investigate/Evidence views for the concise answer and original records.

## Additional coverage proposals

| Priority and area | Assessment and proposal | Complexity and impact |
| --- | --- | --- |
| P1 · Resource and failure chains | [collectors.status](../faultlens/collectors.py), [incidents.analyze](../faultlens/incidents.py) and [resource_history](../faultlens/resource_history.py) establish basic host pressure context and kernel reports. OOM global/cgroup scope is partial, and no victim-to-unit, limit or allocation mechanism is inferred. Distinguish current CPU execution, steal and iowait, swap capacity from churn, free memory from pressure, and cgroup limits from host totals. Consider optional current PSI, cgroup v2 pressure/events/limits and endpoint-relevant file descriptor limits after the evidence model. Keep reads targeted. | Medium to high. Small existing-access procfs/cgroup reads, fixed scope. No new dependency. Historical observations only when recorded. |
| P1 · Storage and hardware | Current block/inode exhaustion and supported I/O/ext4/watchdog signals already exist. Add narrow kernel signatures for controller timeouts/resets, supported filesystem corruption/read-only remount, MCE/EDAC and thermal throttling, plus device→mount→unit linkage only where historical identity holds. Broad media failure attribution remains unavailable when the host sees only a virtual disk or generic error. Optional existing-access SMART/NVMe health may clarify current device warnings, health counters and errors, but a current snapshot cannot reconstruct a past fault. [smartmontools source](https://github.com/smartmontools/smartmontools/blob/main/src/smartctl.cpp). | Medium for journal and identity rules. High for a new native adapter with bounded device enumeration and standby/power-state safety. No hardware tests, setting writes or access changes. Approval required for the adapter. |
| P2 · Software and configuration changes | Start with bounded existing dpkg/APT transactions and explicit unattended-upgrade and service lifecycle records. Retain transaction time semantics/timezone, old/new package versions where recorded, result and relation to affected unit. Kernel installation and the booted version are separate events. Later consider existing audit, systemd reload/config-history, container lifecycle, driver and firmware sources only where source identity, metadata and access are reliable. Rotated, missing, ambiguous and unsupported sources remain explicit. | Medium for package evidence. High for wider scope. File/date/byte/record caps, no mandatory dependency. Optional new sources need approval. Monitoring and unverified administrator attribution remain excluded. |
| P2 · Optional Sysstat/SAR history | Missing. Complement Atop with existing compatible recordings through bounded native `sadf` structured output, not by implementing a second binary parser. Assess CPU, steal, memory/swap, disk latency/utilization, network rates/errors and pressure only when the relevant fields were recorded and are compatible. Atop remains valuable for per-process evidence. Never combine both as independent observations of the same counters or invent missing intervals. Test timezones, archive formats, gaps, resets, units, absent activity fields and unsupported versions. [Sysstat upstream](https://github.com/sysstat/sysstat/blob/master/README.md) · [Packaged sadf manual](https://manpages.debian.org/testing/sysstat/sadf.1.en.html). | Medium to high. Bounded files/dates/output, optional installed tool only, no install/enable/change or conversion of originals. Adapter requires approval. |
| P2 · Network-mediated service disruption | [Network review](../faultlens/network_review.py) has backlog, interface, errors, retransmits, route and peer context. Missing local conntrack utilization/limit evidence, resolver-specific evidence and historical linkage to service capacity. Correlate workload/CPU, pressure, listener identity, service logs and contemporaneous historical rates when available. Require known capacity/usable interval for saturation. Distinguish routing configuration from flow choice, DNS application errors from resolver outage, local firewall evidence from historical policy, and rates from attacks or upstream visibility. | Medium. Reuse existing counters and optional bounded local read-only measurements. DNS requests, network probes, packet capture and unverified provider assertions remain excluded. |
| P2 · General baselines and readiness | Build from existing `security_analysis.traffic_indicators` and `coverage.sample_coverage`. Compare normalized CPU/memory/resource/interface/service rates with comparable interval, workload/time-of-day, boot and stable identity. Prefer median and robust spread with an explicitly tested minimum population. Cold start, missing fields, changed devices, changed interval or workload can yield “insufficient comparable samples.” Add per-inquiry evidence availability, dates actually covered, configured versus observed retention/sampling, recent successful replay, explicit loss and practical next checks. | Medium. Small per-series windows, bounded read/reuse, no persisted database, no new dependency. |
| P3 · Local report export | Existing `--json` and interactive copy satisfy manual extraction. Consider explicit incident report save using the current presentation/serialization model, scoped evidence selection, preview, restrictive file creation and no silent overwrite. Include scope, uncertainty and original evidence policy. | Low to medium. Bounded local write only on explicit request, with no external receiver. Requires owner approval. |

## Validation backlog and acceptance

The local release checkout passed all 744 tests with `.venv/bin/python -m unittest discover` in 166.7 seconds, including the existing synthetic resource gates. The two P0 reproductions above are independent checks outside the existing suite. Release qualification is historical evidence and was not rerun for this documentation review. No production host, journal or hardware was used.

Use existing synthetic runner injection, realistic fixture semantics, isolated Debian/Ubuntu checks and native read-only contract tests. Record where coverage is insufficient. Passing a parser fixture does not validate a causal rule on live hosts.

| Scenario | Existing coverage | Acceptance for the next implementation |
| --- | --- | --- |
| OOM → service failures, including a container-specific limit | [Kernel incidents](../tests/test_incidents.py), [service diagnostics](../tests/test_service_diagnostics.py) verify reports in isolation | Same boot plus matching victim/cgroup/invocation permits a supported consequence. Different unit, reused PID, missing cgroup or simultaneous unrelated failure remain unlinked. Compare host pressure vs local limit and explicitly state missing metrics. |
| Storage errors → blocked tasks, full blocks/inodes and read-only remount | [Stalls](../tests/test_stall_rules.py), [system resources](../tests/test_system_resources.py), [reconstruction](../tests/test_reconstruction.py) | Distinguish block from inode exhaustion, one device from an unrelated mount, and current full filesystem from historical service failure. Include reset/remount, a contradictory device mapping and no-record cases. |
| CPU saturation, steal and pressure | [Atop CPU](../tests/test_atop_cpu.py), [extended Atop](../tests/test_atop_extended.py), [system resource UI](../tests/test_system_resource_ui.py) | Cases for high execution versus high steal versus high iowait, sparse and unequal intervals, a missing cgroup and multiple plausible explanations. Never infer provider contention from steal alone. |
| Ordinary traffic, network saturation, service/connection pressure | [Network investigation](../tests/test_network_investigation.py), [network UI](../tests/test_network_investigation_ui.py), [security analysis](../tests/test_security_analysis.py) | Keep high traffic with no loss/queue pressure ordinary or unclassified. Interpret duration/capacity, distinguish listener backlog from conntrack/FD exhaustion and distinguish outbound connection failures from listener failure. Missing route, DNS or upstream evidence stays unknown. |
| Upgrade followed by unit failure and recovery | Transaction correlation lacks a fixture. [service UI](../tests/test_service_ui.py) verifies local message navigation | Verify transaction, affected component and unit invocation independently. Test unrelated same-time package upgrade, rejected/partial transaction, repeated mentions, restart success, and credible competing storage or configuration issue. Order does not prove causation. |
| Unexpected reboot and incomplete evidence | [Problem workflows](../tests/test_problem_workflows.py), [journal loss](../tests/test_journal_loss.py), [reconstruction](../tests/test_reconstruction.py), [pstore archive](../tests/test_pstore_archive.py) | Preserve last-visible vs last-actual distinction through gaps, clock jumps, boot-ID conflicts, open-ended tails, same-boot order and a missing previous boot. Verify corroborated shutdown initiation versus unverified completion and fragments whose boot is unknown. |
| Healthy, empty, capped, conflicting and duplicated evidence | [Investigation demo](../tests/test_investigation_demo.py), [workflows](../tests/test_problem_workflows.py), [evidence links](../tests/test_evidence_links.py) | Opposing evidence remains visible. Duplicate cursor views count once with provenance. Unrelated simultaneous issues stay separate. Healthy synthetic observation, unclassified warnings, missing data and capped search are different outputs, with no all-clear from missing evidence. |
| CLI/TUI parity and cost | [Textual workspace](../tests/test_textual_workspace.py), [benchmarks](benchmarks.md), [resource budget](../tests/test_resource_budget.py), [package verification](debian-package.md) | Same retained hypotheses/coverage and evidence in CLI and TUI, unchanged entry points and backward-compatible JSON additions. Prove no extra reads in default synthesis. Use worst-case capped inputs, cancellation, hostile logs, installed PTY and existing bounds. |

## Ordered implementation sequence for approval

1. **P0 · Repair existing evidence paths.** Add single-partition CLI and TUI Atop regression coverage alongside technical `diagnose`, empty/failed source, multi-boot decline, original reference and cancel tests. Preserve the base journal result when the optional reader is unavailable. Correct within-boot service ordering and add backward clock, tie, cross-boot and 201-record cap checks. **Low to medium**. Reuse existing reads and limits with bounded ordering and validation.
2. **P1 · Align scope and normalize evidence.** Carry originating inquiry window and resolved boot into service follow-up, keeping explicit source coverage and current observations separate. Add boot-cap follow-up, incident-aligned Atop selection within approved limits, canonical journal identity with original links, and validated unit/invocation metadata. **Medium to high**. Require bounded storage, CPU and cancellation measurements. Request approval before increasing file/collection caps or adding sources.
3. **P1 · Deliver deterministic hypotheses on retained data.** Start with OOM-to-service and storage-to-stall, then add incident/recovery and network pressure relationships. Add conflicting, duplicate and unrelated events before broadening rules. Explain the result in the existing Investigate/Signals/Evidence and CLI, with per-candidate references and why confidence remains limited. **High**. No new dependency or collection by default. Limit hypotheses, links, retained bytes and ranking work. Indexing should use time and memory proportional to capped retained inputs, with sorting bounded by the same caps. Measure the overhead against the existing large synthetic and installed scenarios before setting any new source budget.
4. **P2 · Add targeted evidence in order of observed value.** First package transactions and lifecycle events, then resource/pressure and storage signatures, network pressure evidence, optional Sysstat, then robust baselines and readiness for any approved new source. Review configuration/audit/container/driver/firmware and SMART/NVMe as distinct opt-ins. **Medium to high** per source. Each addition needs bounded collectors, malformed/permission/retention cases and a measured benefit over existing readings.
5. **P3 · Decide whether to implement explicit local export.** Approve format, scope/provenance, destination and handling of sensitive diagnostic data first. **Low to medium**.

### Approval and release boundaries

Approval is requested for the sequence before implementation. Confirm separately before adding optional native readers or new device access, widening collection windows/caps, adding an export write path, changing privileges, or adding dependencies. Active fault generation, remediation, packet capture, probing, hardware self-tests, monitoring daemons, databases, cloud and telemetry are outside this plan.

Preserve repository security, source, platform, package and CodeQL gates. Existing per-scenario regression limits are CPU under 1 s, wall under 2 s and peak RSS under 50 MiB for CLI or 80 MiB for the terminal workspace, plus existing aggregate and constrained-profile gates. These results use synthetic workloads and do not establish incident accuracy or real-server cost. No release publication or repo policy change is part of this review.

### Reconciliation with the previous plan

SSH statistics, firewall/Fail2ban and port accessibility were delivered in PRs #74–76 and shipped in 1.2.0. Firewall reader/layout corrections and per-port INPUT assessment shipped in 1.2.1. The service-history period item was partly delivered in 1.2.2. Unit lifecycle, origin scope and historical correlation remain open. Incident-aligned Atop and storage-fault follow-up are still open, with existing replay and storage signals reused above. Historical execution records remain in the [delivery plan](delivery-plan.md) and release verification remains in [release readiness](release-readiness.md).

## Implementation following the 1.2.2 review

The P0 fixes are implemented with regression tests. The first P1 change passes the
originating investigation's time bounds and resolved boot ID to service logs. An
unresolved historical boot blocks the follow-up. Finding totals suppress repeated
matches for the same rule and verified journal reference within a boot. Each query
still retains its original records and its own coverage counts. Investigate also aligns Atop replay to the inquiry window and reports partial
coverage across local calendar dates. Journal evidence now retains validated
systemd unit, invocation and job-result fields. Expanded lifecycle interpretation
and hypothesis evaluation remain proposed work.

The first OOM rule now links a retained kernel victim to a supported system
service cgroup, within the same boot and a five-second monotonic window. It
reports invocation evidence separately and links the journal originals. Conflicting
unit or invocation records, repeated victim PIDs and missing context prevent
a stronger association. The rule describes the affected service. What caused
memory pressure and whether the service recovered remain open questions.

The first storage rule now links supported kernel storage reports to blocked
tasks within one boot using the reported block-device identity. It distinguishes
an explicit I/O wait report from a generic blockage and marks name-only, tied
and conflicting evidence. Device-layer attribution and broader hardware
failure analysis remain separate work.

Service lifecycle findings now connect eligible systemd failures, restart
schedules and start outcomes within one boot and a five-minute journal window.
A later start is presented as a manager observation with sustained recovery
unverified. Ties, mismatched invocation evidence and subsequent failures or
stops have explicit uncertainty states.

An initial network-to-service rule now correlates explicit socket buffer error
reports with a subsequent manager failure for the same service invocation.
Kernel queue and overlapping retained Atop pressure can provide uncertain
context without inferring service ownership, external reachability or attack.

Investigate now presents a bounded root-cause overview built from existing
OOM, storage, service-recovery and network links. It compares explanations
within a boot and affected component, keeps recovery as an outcome, and
lists support, weakening evidence, missing evidence and a next check.
Overall root cause remains Unknown when the retained evidence cannot establish one.

## Future sequence for approval · System changes and firewall impact

Continue the approved RCA sequence first. This extension uses its canonical evidence,
stable incident scope and hypothesis model. The existing package/lifecycle proposal
remains the first historical change source. The firewall, Fail2ban and port views
already inspect supported current nftables and IPv4/IPv6 xtables state, UFW context,
reported bans, listeners, INPUT rules and forwarding/NAT declarations. Extend those
models where the implementation can establish more, using [firewall state](../faultlens/firewall_state.py),
[ports](../faultlens/ports.py) and [port policy](../faultlens/port_policy.py).

| Sequence | Operational value and gap | Complexity, resource scope and acceptance |
| --- | --- | --- |
| 1 · Describe retained changes | Timestamp and reference recorded package, unattended-upgrade and systemd lifecycle events. Evaluate existing audit records, etckeeper/Git history, account/authentication, scheduled jobs, networking, storage/mounts, driver/kernel updates and Docker/Podman events only where accessible and relevant. | Medium to high. Bounded optional readers using existing access. Present old/new values and initiator only when a record supports them. Test unrelated changes, incomplete or misleading audit evidence, rotations and missing configuration history. |
| 2 · Assess impact in the incident timeline | Connect supported changes to dependency, permission, authentication, resource, connectivity and service effects. Distinguish a reported change from a supported contributing relationship. | High. Reuse retained events and cap relationship candidates per component/time window. Test change followed by failure with unrelated controls, contradictory evidence and multiple plausible explanations. |
| 3 · Extend current firewall interpretation | Evaluate Firewalld, Docker/Podman, IPv4/IPv6 differences, conntrack, forwarding and NAT where semantics are known. Explain supported conflicts, shadowed rules, unexpected exposure and possible administrative lockout in existing Network views. | High. Reuse existing bounded reads and compiled rules. Fixture acceptance covers conflicting v4/v6 policy, container chains, order and priority, source/interface conditions and unsupported rules. Compatibility views of the same backend are one source. |
| 4 · Historical firewall and optional local what-if | Investigate correlates retained nftables rule changes and terminal drop traces with exact SSH flows and same-invocation outcomes. Audit-only and UFW label-only evidence remain uncertain. Container disruption and broader historical policy remain open. The opt-in Ports simulator compares proposed nftables INPUT edits for explicit local TCP/UDP flows. It also evaluates supported PREROUTING DNAT and POSTROUTING source NAT around FORWARD, including a conditional tracked reply on the same router. Captured IPv4/IPv6 policy rules and route tables provide outbound and reply candidates and flag possible asymmetry. Supported mark assignments and conntrack save/restore feed masked fwmark policy rules. Local OUTPUT route chains can reroute requests and replies. Locally initiated flows model OUTPUT DNAT, POSTROUTING source NAT and conditional reply delivery through PREROUTING and INPUT. Hairpin analysis compares captured prefixes and optional backend route and rule snapshots, then flags replies that could bypass reverse DNAT. Router proxy ARP/NDP eligibility is evaluated separately from backend neighbor evidence. Unmodeled selectors and end-to-end reachability remain unverified. | High. Fixed input and evaluation limits, no live or temporary rules, probing or packet capture. Test missing historical rules, unsupported constructs and NAT/forwarding ambiguity. The local result does not establish external reachability. |

Optional readers and offline simulation require owner approval before implementation.
No configuration tracking daemon, persistent database, mandatory dependency or
automatic changes are proposed. Preserve the existing security, platform, package,
CodeQL and resource gates.

### Current implementation

The local what-if work now includes forwarded NAT, policy routing and hairpin
return analysis with router proxy, bridge, neighbor, VLAN and FDB evidence.
The scope remains local and read-only. Historical account coverage includes
explicit auditd user and group creation, deletion and individual membership
results from the audit logs already read by Investigate. Account events carry
the reported audit login UID when present and leave incident causality unverified.

Retained file evidence now identifies recognized sudo and authentication
policy, scheduled jobs, network configuration, and storage and mount
configuration. Exact-path systemd diagnostics can link a recorded file
operation to a later failure for the same service, timer, mount or automount
when the retained boot and timeline support that sequence. Evidence of
effective policy changes, scheduler completion, live IP reconfiguration and
independent mount state remains open where only file or journal reports were
retained. Investigate now shows bounded cron dispatch, networkd carrier changes
and manager-reported timer or mount activity with links to the original journal
records. Those observations remain independent of file changes unless a
supported relationship is available.

Ports compares determinate IPv4 and IPv6 INPUT decisions for paired wildcard
listeners with the same observed process identity, protocol and port. The
comparison uses comparable captured nftables or legacy xtables evidence,
shows differences and uncertainty, and leaves external accessibility unknown.
The Rule order view identifies redundant and shadowed adjacent literal
nftables terminal rules in captured INPUT and FORWARD filter chains. Broader
firewall work still includes cross-chain and stateful analysis, unsupported
Firewalld rich-rule constructs, and container-specific historical policy
correlation. The firewall view now shows bounded Firewalld runtime policy
and rich-rule interpretations with original evidence and conditional
traffic effects and bounded runtime service-definition expansion, including
service includes and explicit uncertainty around missing definitions or
connection-tracking helpers. The firewall view now reads the running Firewalld daemon's
explicit interface and source bindings and its default zone through two
fixed D-Bus getters with service activation disabled. These are frontend
observations alongside the captured kernel rules.


### Incident decision and verification work in 1.3.0-rc2

Investigate ranks retained boot scopes by the strongest retained journal
priority and receipt time. The case preview preserves monotonic order within
each boot and uses receipt time to choose between boot-local queues. Receipt
time does not establish a causal order across boots. Explicitly supported
package, configuration, and firewall sequences join the same incident case
when they match the exact failure reference. The first check links to the
retained evidence and preserves uncertainty about the underlying cause.

The TUI can hold that case while reading a later, explicitly selected window
for the same service. Manager outcomes and recurrence evidence remain separate
from confirming that the affected application operation works. Broader
historical baselines and explicit report export remain open.


### Stable 1.3.0 scope

Investigate opens with the answer, first check and a short finding preview.
All retained evidence and collection coverage remain available from one entry.
An explicit CLI summary export creates a private new file without raw records.
Atop shows a short CPU execution comparison where six preceding intervals are
contiguous and comparable by recorded host and interval. Workload equivalence,
broader longitudinal baselines, and full cross-chain or container policy
correlation remain open.

### Broader Atop comparisons

Investigate compares incident-aligned CPU, memory and swap measurements, plus
per-device disk and per-interface network measurements in extended recordings.
Each reported deviation includes a typical value, comparison confidence and a
prioritized next check. It reuses up to 24 contiguous retained intervals.
Workload and time-of-day matching across recordings, verified device identity,
service and process baselines, and recorder readiness remain open.

### Workload matching across days

Extended Atop replay in Investigate now compares the incident interval with
one interval per matching day, within a bounded two-week lookback. It matches
the same local time and day type using host configuration and observed
pre-incident process activity. Per-date coverage explains missing or unmatched
references. Verified service identity, direct workload-volume evidence,
per-service and per-process baselines, and recorder readiness remain open.

### Service and process baselines

Investigate compares same-boot systemd failure and restart-schedule reports
within the selected journal scope. Extended Atop compares process CPU, resident
memory and major faults by recorded names and instance counts, with matched
prior days when available. Per-service resource attribution and verified
executable identity remain open.

### Service resource attribution

Investigate now attributes measured Atop processes to recorded system service
cgroups and presents resource deviations per unit. Same-boot journal sender
and manager evidence can support an invocation link. Coverage gaps and
conflicts remain visible. Verification of membership throughout an interval
and service-level resource accounting independent of process sampling remain open.

### Direct cgroup resource baselines

Investigate now prefers recorded service cgroup measurements for CPU and
charged memory and compares direct disk rates and pressure separately from
process RSS or faults. Missing process membership no longer blocks these
comparisons. Deltas need recorded continuity, and earlier time-only
references retain explicit workload uncertainty.

### Cgroup comparisons across invocations

Investigate now separates direct cgroup measurements before and after
reported systemd restart boundaries. Invocations use manager lifecycle
evidence and matching journal senders where available. Ambiguous intervals
remain visible and do not contribute to either phase's median.

### Recovery after restart

Investigate now compares the post-restart resource trajectory with an
independent normal range and checks same-invocation journal evidence for later
failure or interruption. It distinguishes normalization, persistent or
returning deviations, and uncertain follow-up. Application availability
remains a separate check.

### Application response evidence after restart

Investigate now shows recorded HTTP server responses for the restarted
invocation using retained structured service logs. It reuses the scoped unit
journal when needed and distinguishes reported health replies, ordinary
responses, HTTP errors and inconclusive evidence. When replies are absent,
the operator can explicitly request a single loopback HTTP check. Its current
result is shown separately from the historical assessment. The accepted TCP
socket owner and systemd properties can establish the responding service and
its invocation when the main process, worker ancestry or trusted worker
journal metadata supports the link. Worker start timing guards against
reassigning a surviving process to a newer invocation. A shared socket can be
attributed when all stable reported owners point to the same invocation.
A native journal report matching the probe ID, socket inode and status can
identify the writer and allow attribution to that process's invocation.
An explicit local kernel trace can identify the writer of the complete final
header range when compatible tracing and stable process evidence are available.
The comparison reports
different services, boots or invocations and incomplete owner evidence. End-to-end
verification of the original failing operation still requires a check of
that operation.

### Closing the retained-evidence work

The original sequence is implemented for the retained evidence covered below.
The earlier sections document the gaps at each release, including proposals
for capabilities that depend on additional sources.

| Work | Delivered scope |
| --- | --- |
| P0 repairs | Incident-aligned Atop replay with partial coverage and monotonic service-log ordering within a boot. |
| P1 inquiry and hypotheses | Scoped service follow-up, journal deduplication, competing explanations, and bounded OOM, storage, network and service-recovery links. |
| P2 targeted context | Retained system and firewall change evidence, local firewall impact analysis, and resource comparisons across days, services and invocations. |
| P3 operator output | Private explicit summary export and an Investigate view that keeps historical evidence separate from checks run now. |

The two installed shared-socket integration cases passed on the operator's
server with FaultLens 1.4.2. Investigate leads with the HTTP response, supported
systemd invocation and writer uncertainty, with trace evidence available below.

Multi-day matching now checks recorded host ingress volume when useful TCP or
UDP counts cover both pre-incident sampling intervals. A difference greater
than twofold excludes that reference. Missing or low-volume signals leave the
comparison based on process activity and are visible in the coverage. Ingress
volume does not measure the application’s requests.

Historical process comparisons keep identical names apart when the recording
reports different cgroups. They still cannot verify an executable or invocation
from names and sample-time membership. Recording coverage also reports how much
of the requested replay window is covered and when its latest usable sample
ended. Recorder configuration and retention outside the replay window remain
unknown from these samples.

Investigate can reopen a boot omitted by the interpretation cap. The explicit
follow-up retains the original period and visible/system journal scope, with
the omitted partition’s retained records accessible before the new inquiry.

Sysstat is now an opt-in Investigate source through bounded `sadf` replay.
It reports coverage and recorded CPU, memory, swap, disk, network and pressure
independently of Atop. The filesystem details offer an explicit current
SMART/NVMe read for a single native disk. FaultLens checks mount and disk
identity, honors ATA standby skips, and keeps device reports separate from
historical storage evidence.
Ports can compare the captured nftables chains at INPUT, FORWARD and OUTPUT
for five assumed conntrack states. The view gives the matched rules in order,
shows how jumps and returns affect the result, and flags unresolved paths.
Network and Investigate Now with local network context can compare three
conntrack occupancy reads with the reported entry limit. They flag reads near
capacity and report missing or changing limits separately from packet loss and
historical service evidence. Investigate distinguishes retained systemd-resolved
faults from DNS or name-resolution errors reported by individual services. The
DNS view uses the same journal scope and keeps correlation to a named local
stub, the same boot and a bounded preceding interval. An explicit current DNS
read shows nameservers and NSS order from a stable service main PID or a
selected workload PID, including a process in a container. The read distinguishes
that process's network namespace and preserves historical attribution limits.
Service selection can follow a Docker or Podman workload through a delegated
cgroup or a running launcher with a corroborated full container ID. Multiple
containers, mixed namespaces and unattached launchers remain explicit gaps.
Local Docker and Podman inspection can resolve a named launcher reference
and corroborates the returned container PID against current process evidence.
For an exited launcher, the resolver view can use loaded systemd ExecStart
and its completed interval to verify Compose labels or a generated Quadlet
container name against the live runtime PID. Replicas, reused containers and
stale unit metadata remain distinct uncertainties.
For a Compose replica DNS report, an original journal container ID can select
the exact matching live replica. The view retains historical identity when
the live replica has gone or its current start postdates the report.
The resolver action can discover one active loaded Compose system unit by
matching the reporting replica’s labels and launcher interval. It reports
competing units and incomplete discovery separately from the resolver read.
Nearby retained journal process-group and invocation evidence can identify the
historical Compose unit for the exact reporting container, even after a restart.
The resolver view shows that association separately from the current invocation
and configuration. Conflicting historical records and ambiguous current
replicas stay uncertain.
When the failure record names a DNS endpoint and identifies the full container
ID, Investigate shows that historical endpoint. It also displays retained
Docker DNS overrides for the exact Compose replica as configuration evidence.
For Docker's embedded DNS, retained daemon failures can identify upstream
attempts. A matching full container ID supports replica attribution. A shared
question and nearby timestamp alone leave the result uncertain, and live
configuration remains separate.
When a daemon record lacks a container ID, a retained Docker connection and
its corroborated IP assignment can distinguish replicas in the current boot.
Shared addresses, changed endpoints and gaps in the engine buffer remain
explicit uncertainties.
An opt-in local recorder now preserves IP observations and their Docker event
history for replay after replicas are removed or replaced. Earlier boots can
be replayed when observations and events cover the attempt within that boot.
A packaged two-minute systemd user timer offers optional periodic recording.
Investigate reports the current timer state, latest saved observation and
gaps in the selected archive coverage.
An optional user service also captures IP observations on live Docker network
and container lifecycle events. Failed captures and stream interruptions are
retained as coverage gaps in Investigate.
On reconnect, retained Docker events can corroborate a still-active or
previously archived IP assignment. Investigate separates confirmed recovery
from gaps left by missing events or insufficient IP evidence.
Saved Docker event slices can extend replay beyond the native engine buffer
when exact event overlap supports a continuous history in one boot. Disjoint
slices leave a gap and can still support individual events independently.
An optional sequenced Docker lifecycle feed in journald adds an independent
source for Investigate when archived event slices leave gaps.
The journal feed also captures verified operational IP assignments on
connections and starts, so replay can work without a local IP archive.
Broader resolver backends and container-specific firewall interpretation are
further extensions. Direct
application volume, historical executable identity and external dependencies
require evidence beyond the retained measurements.
