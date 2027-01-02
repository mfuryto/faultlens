# FaultLens terminal workspace reference

Start with the [user manual](user-manual.md) for illustrated navigation and
incident walkthroughs. This reference describes the controls, collection scope,
preferences, evidence sources and interpretation limits in more detail.

## Install and launch

If FaultLens is installed from the [.deb package](debian-package.md), launch it
with `faultlens`. From a trusted source checkout, use:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-tui.txt
.venv/bin/python bin/faultlens
```

Running `faultlens` without arguments selects the workspace; `faultlens tui` remains
a compatible explicit alias. In the source checkout, use the virtual-environment
Python shown above, or activate `.venv` before running `./bin/faultlens`. A noninteractive
invocation without arguments reports that a terminal is required; it never silently
switches to a CLI snapshot. Use `faultlens status --json` for scripts. Explicit CLI
commands (including the existing `faultlens --json` status shorthand) work with system
Python without these optional packages. No dependency downloads or installation occur at launch.
The reviewed Textual version and complete pure-Python wheel closure are pinned in
requirements-tui.txt; do not mix UserDock's environment with this project's.

Faultlens does not need root to launch. Source access depends on existing account
permissions. No elevation, account/group changes or host configuration writes occur.

## Navigation

The Evidence status line shows collection coverage. The Investigate assessment
describes what the retained observations support. A readable source can return
no records, and a record cap or access problem can leave the assessment incomplete.
Collection and action messages appear below the evidence status.

| Key | Action |
| --- | --- |
| Left / Right | Previous / next main section, wrapping at either end |
| Up / Down, PageUp / PageDown, Home / End | Move through table rows |
| Enter | Open the selected record, finding, source or setting |
| Esc | Close the current dialog; at the workspace, cancel active collection |
| e | Open unchanged original evidence for the selected row/source |
| v | Keep the selected finding/source/record in Evidence without collecting |
| s | Explain the current snapshot or source coverage |
| r | Explicitly collect the current source section |
| /, n, N | Literal table search; next / previous match without filtering rows |
| Ctrl-Left / Ctrl-Right | Previous / next batch in a source-record dialog |
| q | Quit; in the raw evidence browser, close that browser |
| Ctrl-C | Copy marked text. With no selection, cancel collection and quit with 130 |
| F6 | Copy the highlighted row in the focused table |
| ? | Keyboard, collection and confidence help |

Drag over text in an explanation or an open evidence record to mark it. Copying
uses the terminal's OSC 52 clipboard support. If your terminal blocks OSC 52,
use its own selection and copy shortcut. Many Linux terminals let you hold Shift
while dragging to select text even when FaultLens handles mouse input.

Within an input dialog, arrow keys edit the input instead of switching sections.
Enter applies validated session options; Esc cancels. Boolean collection options
toggle through their table row. Changes affect later collection only.

System status loads on startup. Storage reuses that snapshot. Other sources load when first opened,
then reuses its snapshot on later visits. Changed collection options are applied
when the source section is reopened; r always requests a fresh read. Evidence and
Settings do not collect. Only one read runs at once; switching during a read loads
the currently selected source section after it finishes, without querying intermediate
tabs. Failed or cancelled reads do not retry in a loop; r retries. Read-only coverage defaults on; the scope exceptions below remain explicit. Collection runs in a bounded,
cancellable child process so tabs and cancellation remain responsive. A cancelled
refresh retains no replacement report. Native readers retain their own access and
resource constraints; kernel-uninterruptible I/O remains an operating-system limit.

## Sections and evidence

| Section | Main table / action |
| --- | --- |
| System | Prioritized resource/service readings, current process CPU/RSS, storage warnings and reported logged-in users |
| Health | Operational readings and observed failed services, separate from journal/recording readiness and tool/default details |
| Network | Concrete investigation cards, repeated counter intervals, addresses/link flags, separate IPv4/IPv6 routes and permitted socket owner/service context; all retained sources remain inspectable |
| Storage | Current RAID issues, rebuilds and mount capacity warnings, with disk checks, **Disk history**, **Linux RAID arrays** and **Filesystems** |
| Signals | Review observations and source gaps from the selected inquiry; reuses Investigate data and never runs a separate Network scan |
| History | Named retained event examples with original messages and period actions, alongside explicit optional boot-source investigation |
| Investigate | Problems now, a selected period or before-restart context; investigation answer, actual message excerpts, timestamps and follow-up; all grouped reports and sources remain accessible |
| Evidence | A fixed selected finding/source/record with scope and time, direct record navigation and complete original fields; explicit replacement and return actions |
| Settings | Typed per-user preferences, saved on valid changes; no server configuration editor |

Open **Processes** for ranked PID/name/CPU/RSS rows, then a process for its sampling
interval, memory explanation and original cgroup data. **Reported service** opens
the shared service investigation when a validated system-service association exists.

### Storage

Choose **Storage** between **Network** and **Signals**. **System** and
**Storage** share the same collection time. Press **r** in either tab to
refresh both. **v** pins the selected evidence and **Return to source**
takes you back to Storage.

Open a highlighted array or mount directly, or choose **Disks**, **Linux RAID arrays**
or **Filesystems** for the full lists. If no md array is visible, Filesystems
comes first. **Listed**, **Partial** and **Gap** describe coverage. An
empty readable RAID list shows **None visible**. Press **s** inside a list
to see its limits. [Walk through the example](user-manual.md#check-storage-and-raid).

**Disks** includes whole disks whether or not they belong to an array.
The table separates the supported health reader from its latest result.
Open a disk for identity, size, model and mount paths. **(?)** marks an
uncertain path. Use **Read device health** to check that disk explicitly.
The list retains the result for the current snapshot. Refreshing clears it.
[Disk walkthrough and result labels](user-manual.md#check-a-disk)

Choose [Check all disks](user-manual.md#check-all-disks) to read all eligible
disks in sequence. **Esc** stops the run and keeps completed readings. The
result list puts warnings and counters needing review first, then unresolved
disks and reported passes. **Enter** opens the selected disk for details.

Open [Disk history](user-manual.md#disk-history) from Storage or the completed
check. **Save readings** keeps eligible measurements from the current disk
list locally. Save before another batch or refresh. **Enter** shows the
selected disk's dated values, the limits of its identity match and what to
check first. **Original** opens all retained points for that disk. Earlier
errors, new increases and NVMe wear are shown separately from the SMART verdict.

**Recording** shows the user timer, last systemd result and per-disk
outcomes. **Enter** on a disk shows gaps longer than 30 hours in its daily
recorder series. A successful run can still miss individual disks. Timer
status is available even when the current inventory is empty. See
[daily disk recording](user-manual.md#daily-disk-recording) for setup,
coverage labels and how to stop the timer.

Writable mount space or inode pressure also appears in System. A full
read-only image is informational. These current measurements cannot explain
past pressure. [Source bounds and semantics](architecture/system-process-storage.md)
remain explicit in each source's details.

Open a RAID array for **Affected filesystems**. The path next to a mount
shows how its current block device reaches the array, including LVM and
dm-crypt layers. An uncertain path or incomplete scan leaves some
filesystem impact unresolved.

The same array shows **Potentially affected services** when sampled
processes have open files or directories on its filesystems. **Services**
opens the matching systemd units. Evidence coverage explains uncertain
links and limits of the process and descriptor sample.

For a supported mounted filesystem, select **Read device health** to read
the current ATA SMART or NVMe health information for its disk. FaultLens
rechecks the mount and the disk identity. The result shows device-reported
warnings, reported measurements and why a read was skipped or unavailable.
Device mapper, RAID and USB bridges require separate device context.

In **Investigate → RAID history**, highlight a member loss for a summary of
[earlier SMART and NVMe measurements](user-manual.md#did-the-disk-get-worse-before-it-dropped-out).
**Enter** shows dated changes, confidence and limits. An associated rebuild
uses the earlier disable time. **Current disk health** remains a separate
explicit read. **Data coverage** explains the measurement window.

An active array can appear under **Review** when md reports mismatched
sectors. **Consistency** and **Remaining redundancy** answer separate
questions. An ext4 error count also appears independently of capacity.
Open [Storage incidents](user-manual.md#investigate-a-storage-failure)
in Investigate to compare the timing of kernel reports. Open
[Backup evidence](user-manual.md#check-backup-evidence) to check the job,
its most recent documented outcome and what remains unverified.

### Network

In **Network**, open **Network investigation** for concrete counter, queue, state
or peer observations, their benign alternatives and next steps. **Socket rows**
opens the actual referenced rows; **Reported owners** can open a reported system
service in the shared service/log reader when association is available. This does
not establish a malicious peer, application identity or Internet reachability.
**Addresses and routes** opens independent local sources; **Measured intervals**
shows byte/packet rates for each short interval without a host-throughput sum.
These sources load on opening Network; optional socket collection still
follows Settings. No active scan, capture, external lookup or blocking runs.

Historical network cards expose reported peers/ports and **Referenced records**.
**Investigate logs** selects the card's bounded receipt-time period when available,
or a current/recent inquiry for current observations. Authentication/firewall reads
are enabled, the optional boot filter is cleared, and journal scope still follows
Settings. The query is not peer-filtered; compare original fields and service logs.
Narrow SSH/UFW readers do not cover every authentication or firewall format.

Repeated reports are grouped in the overview rather than called separate incidents.
Source dialogs render at most 64 rows per batch, show the retained total and retain
all records; Next/Previous or Ctrl-Right/Left reach the other batches. Pagination is
a rendering bound, not source truncation or redaction. Details explain observation,
meaning, confidence and next steps. Original and Records open retained evidence.
Raw trees are secondary inspection tools, never the main navigation model.

The workspace retains bounded source snapshots. Signals shares the selected inquiry;
Evidence shares an explicit selection, or that inquiry when no pin exists. One pin
and one inquiry origin can retain older bounded source objects across refresh;
replacing them drops those references. No selection history accumulates. Timestamps, actual report command and changed-option
notices distinguish stale or differently scoped results. No diagnostic snapshots or evidence are persisted.

## Safety and acceptance

Source strings are literal Rich Text with reversible ASCII/JSON escaping, never
markup, links, shell syntax or terminal sequences. Names, IPs, ports, original logs,
process identities and crash content are retained without privacy masking. Base64
represents original bytes; browsing does not decode them to files. Textual developer
endpoints, alternate drivers and log destinations are disabled. Fatal UI errors do
not render source exception text or locals.

Tests drive the real Textual app through Pilot, plus a real PTY for normal quit,
Ctrl-C and terminal restoration. Layout/navigation are checked at 100x30, 80x24 and
40x10, including resize and input focus. Synthetic screenshot previews contain no
host evidence. Actual server/SSH-client acceptance remains necessary; see
[server checks](server-check.md), [stabilization and product fit](stabilization.md)
and [frontend acceptance](architecture/phase-4-acceptance.md).

## Synthetic interface previews

These captures render the actual frontend using invented test data, never host logs.

![System workspace with domain columns](previews/workspace-system.svg)

![Finding meaning and follow-up dialog](previews/workspace-dialog.svg)

Timeline details also retain a separate original position (`p` / Position), so the
finding and its timeline reference can both be inspected without guessing identity.

## Defaults and lifetime

Saved preferences are loaded at launch. Without a valid saved file, Faultlens
uses the administrator defaults: Problems now with no boot filter, current boot in the overview, recording/retention
checks, socket endpoints, broader kernel/service searches, SSH/firewall searches, and
live/archived crash-evidence reads are On. These read existing accessible sources;
they do not enable logging, configure recorders, grant access or create reports.
Missing sources remain unavailable evidence, never a reason to install or elevate.

"Use accessible system journals" remains Off: this selects system-only scope rather
than enabling journal collection. Accessible journal evidence is already read; forcing
system-only scope can hide usable personal records when system access is unavailable.
Enable it when system-only evidence is intended and existing access permits it.

Atop date remains unset, and extended replay stays Off until an existing date is
selected. No recording/boot association is guessed. Date boundaries remain unset
unless the operator wants to narrow the journal search. These choices preserve source
scope; they are not disabled general monitoring.

## Saving preferences

The normal TUI entrypoint loads `${XDG_CONFIG_HOME}/faultlens/settings.json`, or
`~/.config/faultlens/settings.json` when XDG_CONFIG_HOME is unset, empty or relative.
Valid edits and boot selection save immediately. There is no need to quit normally
to save; invalid edits leave the previous file intact. Merely launching the TUI does
not create a file. CLI observations and server configuration are unchanged.

Only the fixed collection settings are stored: booleans, sample duration, overview
count, selected boot, Atop date and optional journal boundaries. No reports, snapshots,
search text, paths to arbitrary evidence, logs or credentials are saved. Boot IDs,
dates and boundaries retain their literal selection across restarts; clear or change
them when investigating another period. Relative boot indices remain relative.

Each Unix account has its own preferences. Root does not load another user's file.
Configuration directories/files must belong to the current effective user, with no
shared writes to the base directory and private app-directory/file permissions.
New app directories use 0700 and files 0600. Symlink components, non-regular files,
hardlinks, wrong owners, unsafe permissions, unknown schema/fields, invalid types or
ranges and files above 8 KiB are rejected. All fields validate before any are used.
Writes use a private temporary file, flush/fsync and atomic replacement; existing
unsafe files are never chmodded or followed.

Settings shows the path and load/save status. If a file is invalid, defaults are used
with a notice. If saving fails, the current session remains usable and explicitly
reports that persistence was not confirmed. Concurrent instances use the last
successful save. To reset defaults, remove the preference file while Faultlens is
closed. Schema 1 preferences migrate explicitly to schema 2, retaining the old boot filter and time values with a notice. A legacy one-sided time range retains its technical single-boot behavior until a new entry is chosen. No diagnostic export is performed.

A supplied initial TUI sample duration seeds first-launch defaults; a saved preference
takes precedence. Use Settings to update that duration for later launches.

## Signals and empty results

**Signals** uses the selected investigation and shows matching observations
and source coverage. For a current counter or socket check, open **Network**.
For earlier SSH or firewall evidence, open **Investigate** and confirm the
period and optional boot filter. Missing journal access, disabled searches
and a search with no matches have different meanings.

Loading, cancellation and unsuccessful collection have their own visible rows even
when no snapshot exists. Esc cancels; r retries after cancellation/failure. Collection
starts after the first screen layout so immediate navigation is not reset by tab setup.
Empty source tables describe this view only: unclassified original records may still
exist; s explains source coverage and e opens originals.

![Signals showing a synthetic OOM report in the selected period](previews/workspace-security.svg)

## Current-server decision views

System, Health and Network use the same interpretation model as their readable CLI
commands. Each starts with a short answer and next step, followed by Check, Result,
Assessment and Meaning/next step. Open a row for full context; compact terminals may
show fewer columns, but values and assessments remain visible. Source-detail tables
keep their value/status columns within the viewport, including after resizing.

- Critical/Review identifies an observed capacity limit or a specific review hint.
  A short CPU sample >=90% gets a disclosed review hint, not a sustained-overload or
  per-process diagnosis. Existing memory/filesystem thresholds remain unchanged.
- Measured means a value or comparison was collected; it is not a whole-server verdict.
- Gap/Partial means a required comparison/source was not established. A reset or an
  inaccessible source never becomes zero activity.
- Info includes optional tools, configuration hints and unverified defaults. No empty
  value or automatic configuration change is used to resolve those uncertainties.
- Active/Idle describes observed interface counters during this sample only. Roles,
  routes and physical/virtual identity are not guessed from interface names.

Health now runs `health --json` instead of the readiness-only `check` operation. It
combines a current resource/manager snapshot with readiness observations and a bounded
system-manager failed-service query. Enter Failed services for unit names, descriptions
and original rows. Failure state is not verified impact or cause. Previous-boot listing,
active recorders and date-named files are separate readiness hints, not verified system
journal coverage or complete replay. Deeper recording checks still follow the existing
preservation preference; the settings schema is unchanged.

Network shows at most three relevant interface examples; comparison gaps and observed
error/drop growth take priority over activity. All interfaces contains every retained
row, including idle entries. RX is received traffic, TX is sent traffic, in bytes per
second with IEC units. Overlapping virtual/physical layers are never added into a host
throughput total. Requested CLI socket output retains all endpoint rows; TUI sockets
remain available in their own domain table. `--details`/`--json` retain full source data.

See [milestone 1 design and acceptance](architecture/milestone-1-current-overview.md).

## Find what went wrong

Open **Investigate** directly, or use **Investigate a problem now** from System,
Health or Network. Three actions are always available:

- **Problems now** combines current operational/resource and network readings with
  the last fifteen minutes of accessible journal evidence. Current readings are
  explicitly separate from historical messages; coincidence does not prove cause.
- **A selected period** opens one dialog for start/end with explicit timezone.
  Both values apply atomically. The query can cross restarts and needs no boot
  selection or successful boot-listing command.
- **Before restart** selects retained evidence for the most recent visible previous
  boot. This helps investigate a restart but does not prove a crash or shutdown
  completion from a missing last message.

These explicit actions start without a boot filter. **Boot filter (optional)** can
narrow the inquiry to an index/identity; clear its value for all accessible boots.
The result shows the question, requested UTC window, filter and source gaps. Settings
also retains the selected entry. Saved period boundaries apply only to period mode.

Findings show actual retained message excerpts and timestamps. Enter opens meaning,
uncertainty and next steps; **Records** opens original messages and **Original fields**
retains complete metadata. Each cross-restart finding keeps its own boot/source
context. Boot-local monotonic timelines are never combined across restarts. Each
query retains at most 500 records globally, with at most seven interpreted boot
partitions; caps and invalid/unavailable sources remain visible coverage gaps.

History opens retained report examples and their actual original message when its
reference resolves. **Investigate period** selects two minutes around that receipt
time and clears the optional boot filter. **Investigate this boot** remains an
explicit filter action. Evidence pins the chosen source/finding/records with its own
time/scope; unrelated tab visits and refreshes never replace that pin. It never collects. Repeated
reports can occur in multiple queries and are not distinct incidents or independent
corroboration. No supported match is not an all-clear; unavailable logs are a question
that could not be answered, not a zero-fault result.

Journal originals retain validated systemd unit, invocation and job-result fields
when the source reports them. The record view displays the original field names
so originating and referenced units or invocations stay distinct. Invalid fields
are identified by name while the rest of the record remains inspectable. See the
[systemd journal field reference](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html).

An OOM finding can name a system service when a nearby kernel victim record has
the same PID and a supported service cgroup in the same boot. An earlier sender
record and an explicit manager OOM report can support the invocation when both
report the same ID. A single source is marked possible, and conflicts leave the
invocation unresolved. The investigation evaluates up to 32 distinct kernel OOM
reports for service association and still lists any additional reports. Open the
finding's original records to check the match.
A victim's service does not establish what caused memory pressure.

Storage error findings show the reported device name and block-device ID when
available. A blocked task can link to an earlier error on the same block-device
ID in the same boot, within the reported minimum blocked time and at most two
minutes before the detector report. A matching JBD2 thread name or tied times
can support a possible association. Timing alone leaves the link uncertain.
Open the original records from the blocked-task finding. Device IDs identify
the reported block layer and do not establish a physical device failure.

Service failure findings can show a restart schedule, start attempt and later
successful start job for the same systemd unit within five minutes in the same
boot. The finding retains the original manager records. A missing start result,
ambiguous order, conflicting invocation IDs or a later failure or stop leaves
recovery uncertain. A successful start job still leaves application availability
and sustained recovery unverified.

A service failure can show a supported network-pressure association when the
same unit and invocation reported a supported socket operation with structured
`ENOBUFS` in the preceding minute of the same boot. The original journal records
are linked. A different or missing invocation, ambiguous ordering, a kernel
queue report or overlapping Atop pressure leaves attribution uncertain. Current
counters and listener ownership stay in current context. Neither a pressure
association nor a queue warning establishes root cause or an attack.

Open **Root cause overview** in Investigate to compare explanations for a retained
service failure or blocked task. Each case shows its boot, affected component
when known, support, weakening evidence, missing evidence and a next check.
The Records button opens the evidence behind the selected explanation.
Recovery is shown as a separate outcome. A supported relationship can identify
an affected component or invocation while the overall cause remains unknown.
The overview is bounded to 12 cases. The underlying findings and source coverage
remain available for details beyond the overview.

Atop replay remains opt-in through the Atop date setting. Investigate uses the
inquiry window, including both standard local recording dates when it crosses
midnight. For inquiries longer than two hours, it shows a bounded replay window
around the latest retained warning or critical finding, falling back to the last
retained journal record. With no explicit time bounds, Before restart uses the
same retained-record anchor. Missing, unreadable and empty dates are shown
separately. Usable samples remain visible when one date is unavailable. The
technical Diagnose reader still opens the explicit filename date. Multi-boot
results need a narrower retained scope for optional recording correlation. Source
host and boot identity remain unverified.
Live/archived crash fragments remain independent, without verified boot or event-time
attribution. These options never configure recording or expose reports externally.

For explicitly invented OOM/no-match/unavailable examples, use the separately labeled
[synthetic walkthrough](acceptance/investigation-walkthrough.md). Its technical
single-boot scenario does not replace the primary question/time workflow or real
server acceptance. Signals summarizes supported reports and coverage from the selected inquiry;
comprehensive security/CVE auditing is outside this plan.

## Select the incident period

In Settings, edit **Incident start (date/time)** and **Incident end (date/time)**.
Enter a UTC time such as `2026-11-14T22:20:00Z`, or include the known local offset
such as `2026-11-14T23:20:00+01:00`. The dialog accepts explicit offsets and results display the equivalent UTC time.
A timezone is required; relative expressions and ambiguous local clock times are
not inferred. Empty input clears a boundary. Existing Unix-microsecond input and
saved preferences still work; the saved schema remains unchanged. Invalid or
reversed edits retain the previous preference values.

Use A selected period in Investigate to apply both boundaries and collect, or refresh the selected inquiry.
The summary shows the requested UTC range and optional boot filter. Journal tail, broader kernel/systemd
search, SSH and firewall queries use the same bounds. Source limits still apply;
Atop and pstore have their separately explained temporal/identity limitations.

Diagnostics and Evidence distinguish unavailable/partly unreadable logs from a
readable source with no supported matches. A requested search that failed is never
labeled not requested. Independent findings remain inspectable when the main journal
is unavailable; the summary explicitly identifies the missing main source.

## Logged-in users

System → Logged-in users opens the reported session table: username, terminal,
UTC login time and source address/reported source. Enter explains an individual
record and its native state; e retains all original fields. A fallback or empty
accounting result never proves that no users are logged in. See
[session sources and limitations](login-sessions.md).

## Investigate a failed service (1.0.1+)

Open **Health**, choose **Failed services**, then open a service row with Enter.
The service view loads automatically and separates the current manager state,
service description, last reported state change and retained unit logs. Supported
messages show the actual error, meaning and a suggested investigation step.
**Logs** opens all retained messages with timestamps; **Original fields** keeps exact
source data. Use `r` to refresh and Esc to return or cancel a pending read.

The service view uses the inclusive start and end from **Investigate → A selected
period** for its system journal query. It also uses the resolved boot filter
from the originating investigation when one exists. Before restart follows the
resolved previous boot. An unresolved requested boot blocks the service query
until the inquiry resolves it. Without inquiry scope the default is the current
boot. It shows the current manager state alongside up to 200 retained log records. Existing journal access
determines what is available. Within each boot the period view follows monotonic
journal time. The order between different boots is approximate. Status and log
availability remain independent.
See the [service commands and collection limits](cli-reference.md#investigate-one-failed-service).

## General service workflow (development after 1.0.1)

Open Health → Failed services → a service → Messages. The manager result is explained
independently of log availability. The message table prioritizes supported reports
and error/warning records without hiding retained informational or unknown messages.
Open any row for its actual text, interpretation, next step and same/different/
unverified invocation scope. Context opens neighboring records; original fields
remain available. Investigate period selects a bounded interval around receipt time
using the current journal-scope setting. Current System/Network explicitly collects
comparison readings; neither those readings nor temporal proximity prove an earlier
cause. Esc returns through the dialog stack and still cancels a pending service read.

## Follow an inquiry without losing its evidence

Open a History report, service message or network observation, then its period/log
follow-up. **Inquiry origin** keeps the selected subject available. A service or peer
subject is navigation context, not an implicit query filter; actual bounds, journal
scope and optional boot filters remain visible. Source partitions retain their own
boot identity and parent inquiry scope. Current snapshots remain collection-time
measurements, even when associated with an inquiry about journal evidence.

Open Signals to review that same inquiry's findings and source gaps. When no inquiry
has been retained, it loads the configured inquiry through Investigate's collector.
Refresh repeats that inquiry; failure/cancellation never substitutes a Network report.
Supported repeated references are consolidated only in this preview; original query
results remain accessible and are not independent corroboration.

Press v or the Evidence button in a source/message/service dialog. The Evidence
section fixes the exact chosen objects and owning source. Open the retained selection
for explanation/records or Full original report for technical fields. **Return to
source** returns to its section; a source refreshed in the meantime may differ.
**Use current inquiry instead** explicitly replaces the fixed selection. Navigation
contexts and evidence are session-only; saved preferences retain their existing schema.
Settings explain each option's purpose and last cached source availability without
probing or implying that On grants access. See [the flow design](architecture/coherent-investigation-flow.md).

## Action toolbars after 1.2.0

Modal actions use aligned buttons with visible backgrounds and keyboard focus.
Wide terminals keep time windows and source actions on single rows; narrow SSH
terminals wrap the same actions into aligned rows. The selected history window is
highlighted, and unavailable actions remain visibly disabled until a result loads.
Controls, refresh/cancellation, saved preferences and original-evidence shortcuts
are unchanged. Color follows the terminal/theme rather than adding a preference.


Open **System changes** in Investigate to review retained package actions and
systemd lifecycle reports. A start attempt followed by failure supports a
sequence when the manager reports the same boot, service and invocation.
Open **Records** to inspect both journal entries. A later lifecycle report is
shown as occurring after the failure. Conflicting or incomplete evidence leaves
the relationship uncertain.

Package actions come from dpkg and APT history. APT completion reflects a
closed transaction without a recorded error. A matching dpkg installed-version
record can confirm an individual change even when its APT transaction failed.
The unattended-upgrades log shows reported run outcomes, and APT history can
identify unattended-upgrade as the initiating program. Candidate package lists
in unattended-upgrades logs do not establish per-package completion.

A supported package-to-service sequence requires matching APT history and
terminal intervals, an explicit failed systemd job during configuration of
the matching package/version, and one retained manager failure for that unit
inside a short transaction. **Records** opens the manager report. Package
logs carry no boot or invocation ID and do not establish the cause of the
service failure. Logs use current host timezone rules. Coverage identifies
sources that were unreadable, incomplete or over the byte limits.


Systemd reports in **System changes** include manager reloads, service reload
jobs, unit configuration diagnostics and explicit reports that a unit command
changed or a configuration error blocked startup. A failed reload result can be
paired with its attempt when boot, unit, job ID and ordering agree and any
reported invocation IDs are consistent. **Records** opens the source entries.
A successful reload or nearby configuration diagnostic leaves a later failure
uncertain, even for the same service. The view shows a reported configuration
file and line when available. It cannot reconstruct prior file contents or
attribute edits from current files.


Historical configuration observations in **System changes** come from the
bounded ends of the local auditd log and its first uncompressed rotation, and
the latest 64 first-parent commits of an existing Git-backed etckeeper
repository. Auditd records can establish a successful file operation. Opening
a file for writing leaves modification unverified. Etckeeper identifies
tracked paths changed in a commit and the recorded commit time. Only path and
source metadata are retained, including the audit event serial or Git commit
ID. Coverage depends on audit rules, source access and retention. The change
details identify recognized account, sudo, authentication, scheduled job,
network, storage and mount paths. Audit also recognizes individual crontab
paths in the local spool. A path identifies the area affected by the operation.
Its effective settings and the result of any later reload remain unknown.

Supported audit records show individual group membership additions and removals
alongside user and group creation and deletion. The details preserve the
reported result, target group when present, and the audit login UID when
available. Account operations alone leave the incident relationship uncertain.

A supported sequence requires a recorded change, a systemd diagnostic naming
the exact path and unit, and an ordered failure for that unit in the same
retained journal boot. This applies to services, timers with schedule-related
paths, and mount or automount units with mount-related paths. Boot evidence must bracket the historical
timestamp. **Records** opens the diagnostic and failure reports. Missing
matches, competing changes and conflicting clock or unit evidence leave
the link uncertain. Audit and Git data carry no journal boot ID, and the
association cannot recover historical setting values or establish root cause.


**System changes** also shows reported cron dispatches and networkd carrier
changes when identifiable records are retained in the journal tail. Timer,
mount and automount observations show systemd unit activity. Open **Records**
for the original evidence. Cron dispatch leaves completion unknown. Timer
activation leaves the triggered job unverified. Carrier state leaves IP
connectivity unverified. Mount-unit activity leaves independent mount state
unverified.

**System changes** also shows reported Docker and Podman container starts,
stops, restarts and exits. Podman coverage depends on retained journald
events. Docker coverage depends on access to the fixed local engine socket
and its recent event buffer. The view reports missing sources explicitly.

Podman events can be associated with a service failure through a matching
boot, system unit and invocation. Docker events require a journal record
from the service containing the same full container ID, a matching failure
in that invocation and consistent journal timestamps bracketing the engine
event. Shared runtime services, container names and close timestamps are
insufficient for a supported link. **Records** opens the retained journal
evidence. A reported restart leaves completion and service recovery unverified.


**System changes** separates recorded kernel, driver and firmware package
actions from runtime version reports. A kernel image package can be linked
to a later boot when its exact release matches a retained kernel banner.
Boot banners from the selected scopes can show a release difference between
boots. Earlier journal entries provide boot context for the selected period.

Supported runtime reports include the booted Linux release, NVIDIA module
versions, USB driver registration, loaded iwlwifi firmware and CPU microcode
revisions. A preceding version report can be linked to a kernel panic,
NVIDIA Xid or iwlwifi microcode error in the same boot and component. The
iwlwifi link also requires the same PCI device. **Records** opens the
evidence. Missing, conflicting or capped version evidence leaves the link
uncertain. Firmware image loads and package versions describe different
observations. Generic BIOS and device firmware revisions are outside this
view unless a supported runtime report identifies them.


**System changes** can read historical Netfilter audit operations, retained
nftables monitor output and UFW block-labelled packet logs. No monitoring or
tracing is started. A supported rule-to-drop sequence requires the same
retained monitor stream and boot, plus matching family, table, chain, rule
handle and expression in a later terminal drop trace. Intervening changes
and record limits leave the rule attribution uncertain.

SSH linkage requires the numeric TCP endpoints from the same packet trace
and an exact retained OpenSSH connection. A later SSH timeout must match the
process and service invocation, or a systemd failure must identify that
invocation. These events document a sequence and leave the cause of the
failure unverified. Audit records alone lack packet verdicts, and a UFW
label alone does not establish the final verdict. **Records** opens the
retained journal evidence.


Open **Network → Port accessibility → Simulate** to compare a local JSON
rule proposal with the retained nftables snapshot. The results show
the current and proposed verdict for each named SSH or service flow.
Open a row for its exact endpoints, decision reason and legacy iptables
context. See [proposal format and scope](cli-reference.md#offline-firewall-simulation).


For a forwarded flow, choose `"path": "forward"` in the proposal. Its
details show the destination before PREROUTING, the current and proposed
DNAT targets, outbound route candidates and FORWARD verdicts. The
simulation applies captured `ip rule` entries to the translated packet
and shows the matching rule priority, route table and next hop. An explicit egress can override the candidate for the firewall
check, and the details flag any conflict.


Forwarded-flow details also show POSTROUTING source translation and the
expected reply destination. Set `"return_path": "same-router"` and provide
the original source address and port to compare conditional reply verdicts.
The candidate route back to the original client is calculated separately.
A different reply egress and request ingress are flagged as possible
asymmetry. Local INPUT flows also show the reply route candidate.
Unresolved rule selectors, ambiguous next hops and missing snapshots
can leave the route uncertain. The router and conntrack entry used by a remote reply
remain assumptions.

Open a flow to see the packet and conntrack marks used at lookup and
the marks after FORWARD, OUTPUT or POSTROUTING. An accepted local reply
can get a new route when an OUTPUT `type route` chain changes its
packet mark. FORWARD and POSTROUTING leave the chosen route in place.
A conntrack mark saved there may affect the reply if a rule restores
it to the reply packet before lookup. Unresolved marks and rule order
are shown in the flow details.

Choose `"path": "output"` for a connection initiated on this host.
Its details show the initial route, the OUTPUT DNAT target and any
reroute, and the request leaving after POSTROUTING. For a tracked
reply, the INPUT tuple shows the backend before reverse DNAT. The
restored tuple shows the original peer after reverse DNAT. The
reply verdict is conditional on the supplied connection assumption.

When REDIRECT or DNAT selects a local address, the details show the
request at local INPUT and the service reply before and after reverse
translation in POSTROUTING. A local client receives that reply through
loopback. For PREROUTING REDIRECT, specify the ingress interface so the
simulator can look for a unique suitable address.

When a loopback request also uses SNAT, the local INPUT tuple includes
the translated client address and port. The reply details show the
tuple after reverse SNAT in OUTPUT and, if the request also used
REDIRECT or DNAT, after reverse destination translation in POSTROUTING.
The route before OUTPUT and any reroute are shown separately.

For hairpin DNAT, open the flow to compare the published endpoint with
the backend and see the matching interface or prefix evidence. The
reply column flags a possible direct reply or uncertain return path.
Details show the direct-reply tuple when supported and distinguish
source NAT to a captured router address on the backend link.
When the proposal includes `backend_routing`, the details show the
backend lookup and selected next hop separately from the router's
reverse lookup. The reply column flags direct routes, routes via the
router and unresolved paths.
With a backend neighbor snapshot, the detail view shows the ARP or NDP
entry for the selected device and next hop, including its MAC and
state. The IP route remains visible when the neighbor evidence changes
the return-path assessment or leaves it uncertain.
The router proxy section shows kernel proxy ARP or proxy NDP
eligibility separately from the backend's observed MAC. When the
configuration permits a proxy reply and the selected recipient is
unknown, the return path remains uncertain.

The **direct bridge path** shows the captured bridge, client and backend
ports, VLANs, and evidence for or against direct switching. The router's
ARP or NDP table supplies the MAC addresses when the IP and interface
match a usable entry. The detail view shows the source of each MAC or
why it could not be determined. The flow's `layer2` field can supply
independently known MAC addresses. VLAN framing details show the PVID,
ingress framing and egress tagging on each port. FaultLens can infer
tagged ingress from a dynamic FDB entry outside the port's PVID. The
details explain when a native VLAN or asymmetric framing leaves the
direct path uncertain. You can still specify `layer2.client_tag` and `layer2.backend_tag` as an integer VLAN
ID or `"untagged"`. A blocked or unresolved direct path can leave the reply
assessment uncertain. The backend lookup stays visible so you can see
where the backend would try to send the reply.


In **Port accessibility**, a wildcard listener can show an IPv4 / IPv6 INPUT
comparison when both families have a matching observed process identity,
protocol and port. The details report captured decisions for both families.
Incomplete target evidence or incompatible firewall sources leave the result
uncertain. External accessibility remains unknown.

**Rule order** shows adjacent supported nftables accept/drop rules where the
earlier rule prevents the later rule from evaluating the same traffic in one
INPUT or FORWARD chain. The detail includes both original rules. Coverage is
limited to unconditional rules and literal TCP/UDP destination ports.


The Firewall view includes **Firewalld zones**. It shows the running daemon's
reported default zone, explicit interface assignments and source bindings.
The local D-Bus reads disable daemon activation and interactive authorization.
Current zone context leaves kernel-rule ownership and packet verdicts unverified.
An empty active-zone list means that no explicit bindings were reported.


**Firewalld policies** shows runtime inventory, reported active policies,
ingress and egress zones, priority, fallback target and the policy's
reported traffic declarations. **Firewalld rich rules** shows the original
rule and a conditional explanation for supported address, protocol, port,
service, logging and terminal action clauses. Constructs outside this
subset are marked unresolved. Named services are expanded using the local
daemon's runtime definitions, including reported destination and source
ports, IP protocols, destination bindings and included services. Missing
definitions, cycles, helper-dependent traffic and conflicting destination
requirements leave service scope unresolved. Equal-priority rule order and
the effective kernel verdict remain unverified.

Detail reads cover up to eight policies and eight active or default zones,
prioritizing active policies and the default zone. Up to sixteen distinct
referenced service definitions are read across policies and rich rules.
All reads reuse the local D-Bus restrictions from the zone view.


In **Investigate**, open **First check** to see the prioritized explanation and
its original records. For a service case, **Check after fix** keeps the earlier
incident open and asks for a later observation period. Start the period after
your change. The result shows manager start and failure reports for that
service, current manager state, and any coverage gaps. Repeat the affected
application operation separately to confirm recovery.


Investigate opens with the answer, first check and relevant findings. Select
**All evidence and coverage** to browse the complete retained measurements,
source limits and chronology. If the interpretation limit was reached, open
**Uninterpreted retained records**, choose a boot, then select
**Investigate this boot**. The follow-up keeps the original period and journal
scope. **Recorded resources** shows the portion of the replay window covered
by retained intervals and the latest usable sample.

When Atop samples are retained, open
**Historical baseline** to see the largest actionable deviations, the recorded
value and its typical value, the strength of the comparison and what to check
first. The view compares the latest retained interval overlapping a finding
with the median and spread of 6–24 contiguous preceding intervals.

The baseline covers CPU execution, I/O wait, steal, free RAM and swap use.
Extended recordings can include disk I/O time, interface drops and traffic
rates. A short comparison or one based on a device or interface label is
marked **Limited**. Missing data and gaps reduce coverage. Confidence
describes the recorded comparison. The workload and incident cause are
still unverified.

In **Settings**, enable **Replay Sysstat history** to show a separate
**Sysstat history** entry in Investigate for existing SAR recordings.
Open the entry for coverage, missing measurement families, restart markers,
and the recorded CPU, memory, swap, disk, network and pressure values for
each interval. The view uses the selected window, or the last retained
journal receipt for **Before restart**, and replays at most two hours.
It requires the existing `sadf` tool and readable daily recordings.
Atop and Sysstat may describe the same host counters, so the sources are
shown separately.

With extended Atop replay enabled, **Multi-day baseline** checks the same
local time on up to four weekdays or weekend days of the same kind within
the preceding two weeks. The reference uses one measurement per matched date.
FaultLens checks recorded host, CPU count, RAM and swap capacity, sampling
interval, and active process names and counts in two continuous intervals
before each measurement. This lets an incident spike appear as a deviation.
A match requires at least 75% overlap in the recorded process activity. A well
supported host comparison requires four dates with at least 90% overlap and
at least two shared process names. Device and interface comparisons using
recorded labels remain **Limited**.

When both periods have recorded TCP passive opens or received UDP datagrams,
FaultLens checks those counts in the same two preceding intervals. A difference
greater than twofold excludes a reference when the larger count is at least
20. These are host-wide counts. Missing or low-volume counts leave the
match based on process activity.

Open **Coverage and limits** to see which dates matched, which recordings
were missing, and which windows could not be compared. At least two matching
days are required. Ambiguous clock windows are skipped. Windows crossing
midnight need a read from each recording date and can exhaust the four-read
budget sooner. The process match provides evidence of a similar workload.
Actual request volume, service identity and cause remain unverified.

**Service baseline** compares systemd failure reports and automatic restart
schedules for the same unit and boot. It uses up to six earlier two-minute
windows inside the selected inquiry, with at least three reference windows
and prior activity for the unit. The comparison is marked **Limited** because
journal visibility can vary. Capped queries, reported loss and ambiguous clock
mapping can leave the comparison unavailable.

With extended Atop enabled, **Process baseline** compares CPU use, resident
RAM and major page faults for the same recorded process name and instance
count. Recorded cgroup membership keeps groups with the same name separate.
Older recordings can still use a name-based comparison when the references
give a single consistent group.
The baseline uses matching prior days when available, or six or more comparable
preceding intervals. PID changes can occur between recordings. The comparison
is **Limited** because the recording cannot verify executable or invocation
identity.

Select a deviation to see the typical value, the reference windows or dates,
and what to check first. **Records** opens the retained journal reports or
the incident's Atop sample. **Coverage and limits** explains missing history.

**Service resources** groups measured processes by the system service cgroups
and PID lists recorded in the same Atop sample. It requires extended replay
with Atop 2.11 or later and recordings that contain cgroup v2 membership.
When the recording contains direct cgroup counters, the view compares
service CPU, charged memory, read and write rates, and recorded pressure
against the same service cgroup in earlier samples. CPU pressure uses the
recorded `some` stall time. Memory and I/O pressure use `full` stall time.
This works when process
rows or PID membership are incomplete. The service cgroup already includes
its descendants. Negative or missing measurements are skipped. Interval
rates require a preceding recording of the same path and are withheld when
the journal shows a lifecycle change during the incident sample.

The view can use matched workload days or preceding intervals. When process
activity is unavailable, a cgroup reference can match by local time and day
type, with an explicit workload uncertainty. If direct CPU or charged memory
is unavailable, comparable process-only CPU or RSS can still be shown under
its own measurement label. Major faults use process measurements.

The invocation link has its own status. Agreement between the manager's start
report and in-interval journal records for the measured processes with matching
host, PIDs and cgroups supports the link. With a single source or evidence from
only some members, the link is **Possible**.
Conflicting IDs, cgroups or lifecycle changes during the sample leave it
**Uncertain**. **Records** opens the Atop sample and retained journal evidence.
The resource comparison remains **Limited** because membership is a snapshot
and earlier reference samples may cover different invocations.

In **Service resources**, open **Before and after restart** to compare direct
cgroup readings across two recorded systemd invocations. The comparison shows
the median after versus before the restart. It uses at least two usable
measurements per side for each metric and shows up to six intervals per
phase. Earlier invocations whose start is outside the inquiry require a
matching journal sender in each interval and an explicit manager boundary.

Intervals overlapping a transition, containing contradictory evidence or
lacking usable journal coverage are marked **Uncertain** and excluded from
both medians. Open an interval and select **Records** to inspect its retained
Atop sample and journal evidence. The comparison describes a resource change.
Workload and the effect of the restart remain unverified.

Open **Recovery after restart** inside the restart comparison to see the
resource trend and the service journal separately. Normalization requires
two consecutive comparable readings within an independent baseline. A later
reading with the original deviation marks its return. Persistent and newly
observed deviations have their own assessments, as do gaps and uncertain
membership. The baseline uses
matched historical days or clean intervals earlier than the pre-restart
comparison. Time-only references retain workload uncertainty.

A later systemd failure for the same invocation takes precedence over
normal-looking resource readings. A restart schedule, incomplete journal
coverage or application errors can leave recovery uncertain. The outcome
describes the retained period. Check the affected application operation to
verify functionality.

**Application response** in the recovery view shows completed HTTP replies
recorded for the restarted invocation. It uses structured server journal
fields or Caddy JSON access logs when those logs reach the journal. When a
response is missing, Investigate can read a bounded slice of the unit journal
for the same boot and period. **Check after fix** also uses replies in the
selected later unit logs.

Readiness and health endpoint responses, ordinary requests, liveness,
redirects and errors are shown distinctly. Conflicting replies or unavailable
records leave health uncertain. A response observed before a later failure
remains visible with that timing. **Records** opens the original journal
evidence. The journal assessment sends no requests and establishes only what the retained
endpoint reported.

When the journal has no replies, open **Local HTTP check** in **Application
response** or **Check after fix**. Enter an endpoint such as
`http://localhost:8080/health`, then select **Run check** to send one GET.
The check allows plain HTTP on loopback addresses only. `localhost` uses
`127.0.0.1`. Use `[::1]` for IPv6. The request times out after two seconds
and stops at the first final HTTP status, including redirects.

The result starts with whether the endpoint answered and its HTTP status,
the supported systemd invocation, and whether the writer was confirmed.
An invocation can be supported by socket ownership while the writer remains
unverified. **Evidence and limits** shows the check time, tracing details,
and comparison with the selected journal evidence. After receiving the
response, FaultLens allows up to three
seconds to identify the accepted server socket
using both ends of the TCP connection. The socket owner’s cgroup and
systemd’s properties can corroborate the service. A stable match to the
systemd main PID can also identify the live invocation. For a worker, FaultLens
checks when it started and whether its process ancestry leads to the systemd
main process. It also reads recent trusted journal metadata for the exact PID,
cgroup and boot. This can identify a reparented worker or one that survived a
restart. The dialog distinguishes the same invocation, another invocation or
boot, and another service such as a reverse proxy.

If multiple processes share the accepted socket, FaultLens can identify the
response writer when one of those processes reports the write to the native
system journal. Each manual GET carries a fresh `X-FaultLens-Probe-ID` header.
The journal record must match that ID, the accepted socket inode and the
observed HTTP status. FaultLens checks the journal's PID, cgroup, boot and
timing against the live socket evidence, then assesses the writer's invocation
separately. A matching record can identify the writer even when another owner
belongs to a different invocation.

For services that support this check, emit these structured fields directly
from the process that successfully wrote the response status to the accepted
socket:

| Journal field | Value |
| --- | --- |
| `FAULTLENS_HTTP_PROBE_ID` | The request's `X-FaultLens-Probe-ID`, validated as 32 lowercase hexadecimal characters |
| `FAULTLENS_HTTP_RESPONSE_WRITTEN` | `1` after writing the status to the client socket |
| `FAULTLENS_HTTP_SOCKET_INODE` | The accepted connection's numeric socket inode, for example from `fstat(fd).st_ino` |
| `HTTP_RESPONSE_STATUS_CODE` | The HTTP status sent on that socket |

Use the service's native journal API in the writing process, without handing
off the record to a separate logger. A handler that only generates the response
or sends it to an upstream proxy cannot report a write to the client socket.

If the write record is missing, conflicting or unavailable, the writer remains
uncertain. FaultLens can still report a shared invocation when every stable
reported owner supports it. A matching write record from outside the verified
owner set leaves the response invocation uncertain. Quickly closed sockets,
restricted access and changing owners can also leave attribution uncertain.

**Trace check** runs the same single GET with a temporary local kernel trace.
It requires an existing trusted `bpftrace` executable, compatible kernel BTF
and permission to attach the TCP probes. FaultLens does not change permissions.
The trace records socket identity, TCP sequence ranges and process identity.
It captures no HTTP payload. FaultLens checks that one verified process wrote
the entire final HTTP header range and uses the existing systemd evidence for
that process's invocation. Incomplete ranges, multiple writers, changing
socket ownership or disagreement with the journal leave the response
attribution uncertain. The HTTP outcome remains visible if tracing is
unavailable. Closing the dialog detaches the temporary trace. The probes also
have a five-second limit after attachment.

Run both shared-socket verification cases from the installed package on a Linux host
with systemd, trusted `bpftrace` and `ss` executables, and existing permission
to start transient system units and attach the TCP probes:

```sh
faultlens verify-http-trace
```

The command creates temporary loopback-only services without response-write
journal records. They check the worker PID against the process created by the
fixture and the invocation ID against the system manager. When the main
process and worker split the final headers, the tests require the writer to
remain uncertain while the shared invocation is still shown. An opted-in
run fails if real tracing or systemd is unavailable.

The response covers the local endpoint. Upstream
application health, the response body and recovery during the original incident
remain unverified. The journal assessment remains unchanged.

For applications using structured native journal fields, set
`HTTP_ROLE=server`, `HTTP_REQUEST_METHOD`, `HTTP_RESPONSE_STATUS_CODE` and
optionally `HTTP_ROUTE` on a completed request record. FaultLens uses the
journal's unit, invocation, host and boot metadata for attribution. The
response summary retains the status and route category without the request URL.
