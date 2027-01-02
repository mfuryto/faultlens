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
- [Disk history](#disk-history) compares readings for the listed disks and
  lets you save the latest measurements for a later visit. **Recording**
  shows the optional daily timer and which disks lack measurements.
- **Filesystems** lists all retained mounts, including those that could
  not be measured. Open a mount for available space, inode counts and
  **Read device health** on supported disks.
- **Linux RAID arrays** lists the visible Linux md arrays. **None visible**
  means the inventory was readable and returned no arrays. **Gap** means
  FaultLens could not establish the inventory or measure capacity. Press
  **s** in any list for its coverage and limits.

**Listed** describes the inventory. It says nothing about disk health.
On hosts without visible md arrays, **Filesystems** comes first.

#### Investigate a storage failure

Suppose a service can no longer write to `/srv`. Use the same incident period
throughout the investigation.

1. Open **Storage → Filesystems → /srv**. Check space, inodes and read-only
   status. A read-only mount may be intentional. For ext4, check the retained
   error count and first and last recorded error times. These can predate this
   mount or boot. A missing count means the current device or its counters
   could not be verified. A zero count cannot prove integrity.
2. Choose **Investigate → A selected period** around the first failed write.
   Open **Storage incidents** when present. Start with the device and boot.
   A read-only remount following a journal failure helps explain failed writes.
   An ext4 report of an old error count alone cannot date the failure.
3. Compare the preceding two minutes. An I/O or medium error naming the same
   device warrants a disk identity check. For a link reset, controller timeout
   or DMA fault, compare the device path and other disks sharing that path.
   A simultaneous host fault may concern a different device. A changed booted
   kernel is a reason to compare boots, without assigning blame to a driver.
4. For md, open **RAID history** for a member loss or interrupted check.
   Compare the WWN and array UUID before using today's **Storage** inventory.
   A device name such as `sdb` can now belong to another disk.

![Simulated Storage incidents showing a read-only remount after I/O errors and a link reset](previews/storage-incidents-user-manual.svg)

The list shows up to 32 recent events. If an event is missing, check **All
evidence and coverage**, narrow the period and confirm journal access. The
collector never remounts or repairs a filesystem.

#### Check backup evidence

Open **Investigate → Backup evidence** for the relevant period. Compare the
unit and time of **Last reported completion** and **Last failure**. They can
refer to different jobs. A job that reports success after an rclone failure
in the same invocation needs review. Inspect the retry and wrapper exit status
before relying on that run.

![Simulated Backup evidence showing authentication failure and conflicting job completion in one run](previews/backup-evidence-user-manual.svg)

| Report | What to check |
| --- | --- |
| Authentication failed | Check the job's authorization and look for a later successful run. Keep credentials out of support reports. |
| Transfer failure reported | Inspect the affected job, its destination and later retries. |
| Individual transfer or statistics | A copied file or 100% progress can describe only part of the job. |
| Comparison reported zero differences | Confirm which files were compared and when a restore was last tested. |
| Unknown | No supported result establishes completion. Check job logs and retention. |

A backup service can explicitly log `Backup completed successfully` or
`Backup failed` to the journal. FaultLens also recognizes selected messages
from local rclone processes. It never runs a backup, opens rclone configuration,
contacts a destination or tests a restore. Confirm independently that a tested
restore covers the specific affected mounts. RAID redundancy cannot do that.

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
replaces previous results. Refreshing System or Storage clears unsaved checks.
Open **Disk history** before either action if you want to keep the readings.

#### Disk history

1. Run **Storage → Check all disks**, then choose **Disk history** in the
   results. For one disk, use **Disks → Read device health** and return to
   **Storage → Disk history**.
2. Select **Save readings** to keep all new, eligible readings for this
   account. The first check establishes a **Baseline**. Opening the history
   alone never probes a disk or saves data.
3. Repeat the check later and open **Disk history** again. Compare the
   changes before saving. Press **Enter** on a disk for dates in UTC,
   readings, identity limits and the recommended first check.

![Simulated disk history showing pending sectors rising on sda and NVMe endurance use increasing](previews/disk-history-user-manual.svg)

In this example **sda** went from one to four pending sectors. Check backups
and RAID redundancy first, then look for I/O errors on the disk and its
mounts. **nvme0n1** went from 30% to 32% of estimated endurance used. Review
spare capacity and the device limits. Wear alone does not establish failure.

| Trend | How to read it |
| --- | --- |
| Worsening | The latest pair shows more pending, uncorrectable or reallocated sectors, more NVMe media errors or newly set critical warning bits. Check the dates and how many intervals show an increase. |
| Earlier rise | A previous increase is still relevant. Check whether the latest pair stopped rising or only older data is available. |
| Wear | NVMe estimated endurance use increased or available spare decreased. One controller can report the same values for several namespaces. |
| No rise | The compared fields show no further worsening. Existing errors can remain, even with a reported SMART pass. |
| Uncertain | Check for a skipped read, missing fields, a counter reset, conflicting timestamps or ambiguous disk identity. Missing values never count as zero. |
| Baseline / No history | Only one reading or no matching evidence is available. Save a check and repeat it later. |

**Saved only** describes past observations. Run another check for current
health. The view lists disks in the current inventory. A unique recognized
WWID can follow a disk across renames and reboots. Without one, comparison
requires the same boot and kernel disk instance. A reused name alone never
links two readings. Temperature, unsafe shutdowns and error log counts provide
context. Gaps between checks remain unknown.

The private file `~/.local/state/faultlens/disk-health.json` belongs to the
account running FaultLens. Use the same account each time. The view covers
up to 90 days and 4,096 readings across disks. Saving removes older samples
and never duplicates an unchanged check. To clear the history, disable the
timer if active, wait for any running check to finish, close FaultLens and
remove only that file. This history is separate from the
journal evidence in **Investigate**.

#### Daily disk recording

The Debian package includes a **disabled** systemd user timer. Use the same
account for recording and Storage. First try a single capture to check that
this account can read the disks with `smartctl` (from `smartmontools`).

```sh
faultlens record-disk-health
```

Check the counts. If no readings were saved, open **Storage → Check all
disks** to check disk access, identity and power state. Running the command
as another account, including via `sudo`, creates a separate history.
To opt in to daily recording, run

```sh
systemctl --user enable --now faultlens-disk-health.timer
```

The timer schedules a check at local midnight. It needs a running systemd
user manager. If that manager stops between logins, one catch-up check can
run when the timer returns. It cannot reconstruct measurements from downtime.
Enabling the timer does not guarantee an immediate sample.

Open **Storage → Disk history → Recording**. The first line in Disk history
shows the timer state, gaps and latest recorder reading across eligible disks.
The **Recorder** column describes coverage for each disk. **Last check** can
be newer because it also includes manual checks.

![Simulated active daily timer with three of five eligible disks recorded and a gap on sda](previews/disk-recording-user-manual.svg)

Here systemd reports **Succeeded** because three disks produced measurements.
**sdb** was skipped due to its power state and **sdc** had no usable new
measurement. **sda** has a **Past gap**. Return with **Esc** and press
**Enter** on that disk for its latest five gap intervals in UTC.

- **Recent** means a recorder reading is at most 30 hours old with no
  detected gap since the first retained reading. **Stale** means the latest
  recorder reading is older than 30 hours.
- **Past gap** means more than 30 hours between two readings for this disk.
  **Missed** means the latest attempt did not add a sample while a recent
  reading still exists. Check **Recording** for the outcome.
- **No samples** means no matching recorder data. **Excluded** means the
  disk lacks a supported, unambiguous identity. An **Unavailable** timer
  means FaultLens could not establish its state.

The 30-hour threshold allows for scheduling delays. Gaps describe missing
observations and cannot identify why a check was missed. **Recorded** marks
a trend based on recent saved readings without a live check. Direct runs of
`faultlens record-disk-health` count as recorder observations. **Save readings**
in the TUI contributes to trends and leaves the recorder gap counts unchanged.

To stop future checks and keep existing history, run

```sh
systemctl --user disable --now faultlens-disk-health.timer
```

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

**Consistency** is separate from membership. An active array with all
slots occupied can still report mismatches. The [Linux md counter](https://docs.kernel.org/admin-guide/md.html)
counts sectors that were or would be rewritten, sometimes in larger groups.
It cannot identify which copy is correct. Zero alone cannot prove a full
check ran. During a check or repair, refresh after it ends.

Open **Investigate → RAID history** to look for a start, completion or
interruption in the selected boot and period. A completion message does
not contain the mismatch count. Verify backups and the identities of the
members before any intervention. FaultLens never initiates a check or repair.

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

#### Did the disk get worse before it dropped out?

Open **Investigate → RAID history** and highlight **Member disabled**.
**Before member loss** summarizes the saved SMART or NVMe measurements.
Press **Enter** for the disk match, dated readings, confidence and first
check. The following example uses simulated data.

![A member of md23 was disabled after its pending sector count rose from one to four](previews/raid-disk-trend-user-manual.svg)

The pending sector count rose from one to four. A matching WWN ties the
readings to the disk behind `sdb1`. Check backups and remaining redundancy
first. Then compare the times with the **Block I/O reports** and any
controller errors. The change preceded the reported loss. Its cause is
still open.

| What you see | How to interpret it |
| --- | --- |
| Worsening | The last pair shows more sector or media errors, or a new NVMe critical warning bit. |
| Earlier rise | An increase occurred earlier. A later pair did not confirm further growth, or the last reading was already old. |
| Wear | Endurance use rose or spare capacity fell. Wear alone cannot explain a member loss. |
| No rise | Comparable fields showed no increase. An existing error or a failure between checks remains possible. |
| Uncertain | Review the disk match, gaps, missing fields, possible counter resets and controller scope. A single reading cannot establish a change. |

FaultLens compares **saved** checks in the seven days before the journal
reported the disable. This can include earlier boots and time before your
selected journal period. It excludes checks at or after the disable. A
linked rebuild uses that same cutoff. A resync or a rebuild with competing
members has no assigned disk trend.

A journal WWN can support a match after a rename. A nearby saved RAID
binding by itself gives a possible match. A disk name alone is insufficient.
Older archives may lack the identity needed to link a reading. More than
30 hours between samples or before the disable reduces confidence.
NVMe readings may cover multiple namespaces. Check **Measurement limits**
before drawing conclusions.

Use [Disk history](#disk-history) to save readings or enable
[daily disk recording](#daily-disk-recording). Record RAID identities
under the same account when the journal lacks a WWN. Enabling either
recorder now cannot recover missing past observations.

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
