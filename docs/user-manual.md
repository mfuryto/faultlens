# FaultLens user manual

FaultLens helps you work from a symptom to the next check. The terminal interface
runs over SSH or on a local console. Start with what you know, such as the time
of the alert, the service that stopped responding, or the last restart.

## Open the terminal interface

After [installing the Debian package](debian-package.md#install-and-use), run
`faultlens` from an interactive terminal. The package includes the interface.
You can open it as your normal user. FaultLens reads the sources your account
can access. Journal permissions and the server's recording history determine
what you can see.

![Investigate in the FaultLens terminal interface, showing a recorded OOM finding from synthetic journal data](previews/investigate-user-manual.svg)

The tabs at the top switch between sections. In the main table, highlight a row
and press **Enter** to see its explanation or open the suggested action. Use
this detail view if the table truncates text in a narrow terminal. The
status area reports collection progress and source coverage. Read the finding
itself to see what the evidence supports.

| Go here | When you need to |
| --- | --- |
| **System** or **Health** | Check current CPU, memory, processes or failed services. |
| **Network** | Check current interfaces, routes and socket owners, or open **Ports** for listener and local firewall evidence. |
| **Storage** | [Check disks, RAID, space and inode use](#check-storage-and-raid). Follow a disk problem to the affected mounts and services. |
| **History** | Pick a retained event or boot and open an investigation around it. |
| **Investigate** | Ask what happened and review the answer, competing explanations and next check. |
| **Signals** | Review findings and source gaps from the selected inquiry. |
| **Evidence** | Return to a finding or record you pinned while navigating elsewhere. |
| **Settings** | Set preferences for later collection, such as journal scope or optional recordings. |

| Key | Action |
| --- | --- |
| **Left / Right**, **Up / Down** | Switch sections or move through rows. |
| **Enter**, **Esc** | Open the highlighted item or go back. At the workspace, Esc cancels a pending collection. |
| **e**, **v** | Open original evidence or pin the selection in **Evidence**, when available. |
| **/**, **n**, **N** | Search the current table, then move to the next or previous match. |
| **r**, **?**, **q** | Refresh the current source, open keyboard help or quit. |

## Work through an incident

1. Open **Investigate**. Choose **Problems now** for current measurements and
   recent journal messages, **A selected period** when you have the alert time,
   or **Before restart** for the previous visible boot. For a selected period,
   check the displayed time zone and include enough time to see what led up to
   the symptom. Use **Boot filter (optional)** if you need one specific boot.
2. Open **Investigation answer**. Check the period and the scope. If **First
   check** is present, open it for the recommended action and its evidence.
3. Open **Root cause overview** if several explanations fit. Read the evidence
   that supports or weakens each explanation and what is still missing. Open
   the original records before acting on a relationship that is uncertain.
4. Open **All evidence and coverage** if the answer is incomplete. Look for an
   unreadable journal, missing recording or a collection limit. If you need to
   navigate away, pin the record with **v** to keep that exact selection in
   **Evidence**.

**Supported relationship** or **Supported sequence** means the retained records
agree on the displayed link or order. Other explanations may still fit. A
**Possible** or **Uncertain** link needs stronger evidence. If no pattern matched,
inspect the warnings and coverage for the selected period. An unavailable source
cannot tell you whether the fault occurred.

![First check for a synthetic OOM finding, showing why the service link is uncertain, which evidence is missing, and the next check](previews/first-check-user-manual.svg)

## Follow the symptom

### A service failed or restarted

Start with **Health → Failed services** for a current failure. For an earlier
incident, start in **Investigate** and open the affected service from the finding.
**Messages** highlights useful errors and warnings. **Logs** shows the retained
messages. The service view follows the selected period and resolved boot filter
from the inquiry. Its current systemd state reflects the time of collection.

Compare the failed and subsequent systemd invocations. A successful start job
shows systemd completed the start. To check whether the application responds now,
choose **Local HTTP check** when available and enter the loopback endpoint you
want to test. **Trace check** can help identify the response writer and its
invocation on a host with compatible tracing and permissions. Read the result's
uncertainty if multiple processes can write the response.

### Performance dropped or the machine stalled

For a current slowdown, open **System → Processes** for CPU and memory use.
Switch to **Storage** for free space and inodes on each mount. For an earlier
incident, use **Investigate** and the original OOM or storage records. A storage finding may identify the device and
link it to a blocked task when the boot, timing and device evidence agree.

### Check storage and RAID

**Storage** is the tab between **Network** and **Signals**. It shares the
current snapshot with **System**. Press **r** in either tab to refresh both.

![Storage showing a degraded array during a rebuild and high inode use on /var, with simulated measurements](previews/storage-user-manual.svg)

Start with the individual rows above the inventories. Press **Enter** on a
degraded array to see its remaining redundancy and first check. In the
example, the rebuild is still running. Select **/var** to see why it is
critical even though only 73% of its space is used. It has used 98% of its
inodes, so check for growth in the number of files.

- **Disks** lists whole disks and NVMe namespaces, including disks outside
  RAID and disks with no visible mount. Open a disk to see its identity,
  storage paths and health check.
- **Check all disks** reads current health on every eligible disk in the
  list. It appears when at least one disk has a verified, supported connection.
- **Filesystems** lists all retained mounts, including those that could
  not be measured. Open a mount for available space, inode counts and
  **Read device health** on supported disks.
- **Linux RAID arrays** lists the visible Linux md arrays. **None visible**
  means the inventory was readable and returned no arrays. **Gap** means
  FaultLens could not establish the inventory or measure capacity. Press
  **s** in any list for its coverage and limits.

**Listed** describes the inventory. It says nothing about disk health.
On hosts without visible md arrays, **Filesystems** comes first.

#### Check all disks

Choose **Storage → Check all disks** and press **Enter** once. The row shows
how many listed disks FaultLens can try. It runs read-only SMART and NVMe
queries one at a time, using your current permissions. It starts no device
self-test. Opening Storage or refreshing the inventory runs no health checks.

![Simulated check with two disks needing review, two unresolved and two reporting a pass](previews/disk-checks-user-manual.svg)

Read the results from the top. Press **Enter** on any disk for its identity,
measurements, check time and mount paths. In this example:

1. **sda** reports four pending sectors. Verify backups and array redundancy
   first, then check for recent I/O errors on the same disk.
2. **sdc** reported a pass, but two reallocated sectors warrant **Review**.
   Compare the count with earlier readings. A single reading cannot tell you
   whether the count is growing.
3. **sdb** was asleep and **sde** uses an unsupported connection. Both are
   **unresolved**. Retry a sleeping disk when it is active. Check a disk
   behind a bridge or controller with its supported management tools.

**Partial inventory** means disk discovery or some storage links were
incomplete. Open **Disks** and press **s** for the gaps. Counts cover only
listed devices. A reported pass cannot rule out a problem on an unseen disk.

Press **Esc** during a run to stop and see completed results. Remaining
eligible disks show **Not checked**. Press **Esc** again to return to Storage.
Reopen **Disks** to compare the readings or retry just one disk. A new run
replaces previous results. Refreshing System or Storage clears them.

#### Check a disk

1. Open **Storage → Disks**. Match the device name, size, model and WWID
   when available. A name such as `sda` can belong to a different disk after
   a restart or replacement.
2. Press **Enter** to see the full paths under **Mounted filesystems**.
   A path reads from the mount's block device down to the disk. For example,
   `LVM vg-data -> dm-crypt vault -> md7 -> sda1 -> sda` means the mount
   depends on an encrypted RAID volume that uses a partition on `sda`.
3. Choose **Read device health** (**Health** in narrow terminals) for a
   supported disk. Opening Storage alone does not query SMART. Press **Esc** twice to compare the result
   with the other disks. The list keeps checks made here until you refresh
   System or Storage or close FaultLens.

![Synthetic disk list showing a standalone NVMe device, four RAID disks and a USB disk](previews/disks-user-manual.svg)

In this example, **sda** reports a warning. Open it to check which sectors,
thresholds or retained errors were reported. The **(?)** beside `/srv` on
**sdd** means that its role is uncertain. A spare or rebuilding disk can
appear in the array's device list without being an in-sync member. Open
**Linux RAID arrays → md7 → Members** to check its role. **No link found**
can mean the volume is unmounted, hidden in another namespace or outside
the scan limits.

| Health | How to interpret it |
| --- | --- |
| Not checked | No reading was requested or the run stopped before this disk returned a result. |
| Reported pass | The device reported a pass. Review the measurements and check time. A pass cannot establish filesystem integrity. |
| Warning | Review the warning and counters. A retained error may predate the incident. |
| Review | Check reallocated sectors, estimated NVMe endurance use of 100% or more, or spare capacity below the reported threshold. Open the disk for its separate SMART verdict. |
| Skipped | The disk may be asleep or changing power state. FaultLens skipped the read. |
| Unsupported / Uncertain | FaultLens could not establish a supported direct connection or verify the disk identity. |
| Unavailable / Unknown | Check the stated reason, including access, a missing tool or an incomplete device verdict. |

The optional `smartctl` command comes from `smartmontools` on Debian and
Ubuntu. Direct ATA disks and native PCIe NVMe namespaces support the check
when access permits. NVMe health can apply to a controller shared by several
namespaces. USB bridges, memory cards and guest disks can appear without
a supported health check. A hardware RAID controller can hide individual
drives.

#### Inspect an array

Under **Storage → Linux RAID arrays**, open an array to see its
condition, affected members and filesystems, remaining redundancy, and
the first check suggested by the evidence. On narrow terminals, **Metadata**,
**Progress** and **History** are the short labels for **Read RAID metadata**,
**Watch progress** and **Investigate RAID events**.

**Affected filesystems** shows mount points and their current block paths.
For example, a filesystem can sit on an LVM volume above a decrypted
device mapped to the RAID array. The view reads kernel device numbers and
dependencies and follows partitions and device-mapper layers. Changed
mounts or block mappings are **Uncertain**, and incomplete paths can
hide additional affected filesystems. Coverage is limited to the current
mount namespace and visible block devices. Anonymous filesystem device
IDs, other namespaces and inactive volumes can leave gaps. A supported
path explains potential impact from the RAID issue. Filesystem availability
and integrity require separate evidence.

**Potentially affected services** shows systemd services whose sampled
processes held open files or directories on those filesystems. Each
match shows the host mount and the evidence for the link. A match from a
private mount namespace or an uncertain filesystem path is marked
**Uncertain**. Choose **Services** to open the reported service's current
status and logs. Restricted access, services without sampled open files
and inactive services can leave gaps. The scan shows potential impact at
collection time. Service failure and historical use need separate evidence.

Remaining redundancy is the number of arbitrary additional member losses
the reported layout and in-sync slots can tolerate. RAID10 near layouts
use the chunk group with the fewest surviving copies. Other RAID10 layouts,
incomplete or conflicting evidence, and unresolved resync or reshape
states show **Unknown**. A member can share hardware with other members,
so the count is about member slots. The same read-only snapshot appears
under `filesystems.raid` in `faultlens status --json`.

During a rebuild or resync the array shows the kernel's reported speed and an
estimate of the time left when the rate and sync limit support one. Choose
**Watch progress** to compare three readings over about 32 seconds. An unchanged
counter and repeated zero speed suggest a possible stall. Delayed operations
and operations at their configured limit are shown separately. For the same
observation in JSON, run `faultlens raid-progress --array md0 --json`.

Open **RAID history** in **Investigate** to see when Linux reported that a
member was disabled or that a rebuild or resync began. Select an event to
read the RAID report and any related block I/O messages. A matching device
name in a preceding error from the same boot is a possible link. Conflicting
device IDs, tied timestamps and missing logs reduce confidence. The view
reports journal receipt times and uses the selected period and boot filter.
Broader event search can find RAID reports outside the retained journal tail.

From an array in **Storage**, choose **Investigate RAID events** to open
the related entries in RAID history. It uses the retained investigation
when available. Otherwise it uses the selected period or previous boot,
or reads the last 24 hours by default. Open **Data coverage** in the list
or press **s** to see the investigation scope and coverage.

From a historical event, choose **Current array** to collect a fresh
Storage snapshot with its own timestamp. An array name can be reused.
A matching member WWN corroborates the disk link, and a different array
name with the same WWN is shown as a related disk for you to inspect.
Scope and journal evidence remain visible in the original event when you
close the current view.

**Historical SMART/NVMe** shows smartd warnings and supported kernel NVMe
errors around a member disable. A member or parent disk name in the same
boot supports a possible link. Controller-only reports, unmapped disk
aliases and reports from after the disable leave the link uncertain.
When the journal contains a matching WWN or serial number from smartd or
a kernel WWN link, **Historical disk identity** shows the identifier and
its source. FaultLens leaves earlier errors unassigned when the journal
shows a different disk under the same name, or records a removal or
reconnect without establishing the identity again.

In **Storage → Linux RAID arrays**, choose **Save disk
identities** to preserve the current member bindings. The CLI equivalent is
`faultlens record-raid-identity`. The archive belongs to the account that
made the recording. Each save keeps up to 4,096 observations from the
90-day span ending at the newest observation.

For automatic recording, enable the optional timer as the account you use
to run FaultLens.

```sh
systemctl --user enable --now faultlens-raid-identity.timer
```

The timer records every 15 minutes while that account's systemd user
manager runs. **Investigate → RAID history → Data coverage** shows the timer
state, the last service result, the latest saved identity and gaps in the
selected period and boot scope. It flags boot boundaries, clock changes,
long intervals without saved observations and gaps between observations
of a member while other identities were recorded. Failed or missed runs
cannot recreate identities from the past. Disable automatic recording with
`systemctl --user disable --now faultlens-raid-identity.timer`.

An event shows **Data coverage** when missing recordings for its member
and boot limit disk identification, or when missing journal evidence
limits an event relationship. For a rebuild linked to an earlier member
disable, the recording check uses the earlier member event.

**Investigate → RAID history** shows saved observations of the same disk
under other names or in other boots. A matching WWN supports the link.
A matching serial and model, or a recent saved binding in the same boot,
gives a possible link. A matching name from another boot cannot identify
the disk by itself. Gaps between recordings leave membership uncertain.

**Current disk health** explicitly reads the member currently attached under
that name, if it can still be verified. The result is timestamped separately
and cannot confirm which physical disk was present during the incident.

Choose **Members** on an array and open a member to see the disk association.
FaultLens shows a hardware WWID when the kernel supplies one. A kernel disk
sequence can support the link within the current boot. Choose **Read device
health** to check SMART or NVMe on the whole disk. FaultLens rechecks the
membership and disk before and after reading. If the association is uncertain,
refresh **Storage** to see the current evidence.

**Read RAID metadata** on an array opens an explicit `mdadm` read. Leave the
device field empty to inspect current members. Enter a kernel device name such
as `sdb1` to also examine a possible former member. A matching UUID on a
detached disk indicates possible prior membership. An older event counter is
reported when a stable in-sync peer provides comparable evidence. The metadata
read can access sleeping disks and requires existing read permissions.
The same report is available with
`faultlens raid-metadata --array md0 --candidate sdb1 --json`.

If Atop or Sysstat was already recording, enable the relevant replay option and
run the inquiry again. Use the recorded interval and coverage to place the
spike in context. When a historical baseline is available, check which periods
or workloads were compared before relying on the reported deviation.

### SSH, application traffic or DNS failed

In **Network**, open **Ports** to check what address and port a process is
listening on and what local filtering and forwarding evidence is available.
The local result can leave reachability from a remote client unknown. For failed
logins, inspect SSH evidence in the affected time window to distinguish an
authentication report from a service or network symptom.

For name-resolution failures, open **Investigate → DNS and local resolver**.
Check whether the failure was reported by one service or also by the local
resolver. A retained resolver configuration or Docker Compose assignment can
tie the attempt to a replica. **Current resolver** reads today's configuration.
Use the historical result for an earlier failure and check **Docker IP recording**
for coverage gaps if assignment history is important.

## Copy evidence or save a summary

- Press **F6** to copy the highlighted row. To copy part of an explanation or
  record, select text and press **Ctrl+C**. Without selected text, Ctrl+C exits.
- Clipboard copying uses OSC 52. If it is blocked by your terminal or terminal
  multiplexer, use the terminal's own selection and copy shortcut. Many Linux
  terminals let you hold **Shift** while dragging to select.
- To save a short local summary, run `faultlens investigate --save-summary ./incident.txt`
  and supply the same time scope in the CLI if it was a
  historical inquiry. The file contains findings, scope, the next check and
  coverage gaps. It omits original records and refuses to overwrite an existing
  file. Review what it contains before sharing it.

[Terminal workspace reference](tui.md) · [CLI commands and time options](cli-reference.md) ·
[Optional tools and evidence sources](dependencies.md)
