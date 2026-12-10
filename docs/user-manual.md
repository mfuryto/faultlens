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

![Investigate in the FaultLens terminal interface, showing a recorded OOM finding from synthetic journal data](previews/investigate-user-manual.png)

The tabs at the top switch between sections. In the main table, highlight a row
and press **Enter** to see its explanation or open the suggested action. Use
this detail view if the table truncates text in a narrow terminal. The
status area reports collection progress and source coverage. Read the finding
itself to see what the evidence supports.

| Go here | When you need to |
| --- | --- |
| **System** or **Health** | Check current CPU, memory, processes, mounted filesystems or failed services. |
| **Network** | Check current interfaces, routes and socket owners, or open **Ports** for listener and local firewall evidence. |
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

![First check for a synthetic OOM finding, showing why the service link is uncertain, which evidence is missing, and the next check](previews/first-check-user-manual.png)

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

In **System**, review **Processes** and **Filesystems** if the problem is still
active. Check whether CPU use, memory, free space or free inodes point to a
specific process or mount. For an earlier incident, use **Investigate** and the
original OOM or storage records. A storage finding may identify the device and
link it to a blocked task when the boot, timing and device evidence agree.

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
