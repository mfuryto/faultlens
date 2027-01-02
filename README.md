# FaultLens

**Investigate Linux incidents over SSH or from a local terminal.**

FaultLens is for the moment a service stops responding, a server restarts, or
traffic stops reaching an application. It brings system measurements, the journal,
and existing recordings into one investigation. You can see what was observed,
which explanations the evidence supports, and what to check first.

[![Security baseline](https://github.com/mfuryto/faultlens/actions/workflows/security-baseline.yml/badge.svg?branch=main)](https://github.com/mfuryto/faultlens/actions/workflows/security-baseline.yml)
[![CodeQL](https://github.com/mfuryto/faultlens/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/mfuryto/faultlens/actions/workflows/codeql.yml)

## Install

Save the `.deb` from the [latest stable release](https://github.com/mfuryto/faultlens/releases/latest)
as `faultlens.deb`, then install it and open the terminal workspace.

```sh
sudo apt install ./faultlens.deb
faultlens
```

The package includes the terminal UI. Automated installation tests cover
Debian 12, Ubuntu 24.04 and Ubuntu 26.04 on x86-64. APT installs Python if
needed. [Package guide](docs/debian-package.md)

## What you can troubleshoot

| Problem | What FaultLens helps you check |
| --- | --- |
| A service crashed or restarted | Follow failures, restarts and evidence of recovery in the same time window. Check whether an OOM kill can be linked to the affected systemd service and invocation. |
| A server slowed down or stalled | Find busy processes, full filesystems, or storage errors linked to blocked tasks. Compare with earlier workloads using Atop, or replay CPU, memory and disk activity from Sysstat. |
| A disk reported errors | Run [Storage → Check all disks](docs/user-manual.md#check-all-disks) to find affected disks and mounts. [Disk history](docs/user-manual.md#disk-history) shows rising SMART errors and NVMe wear. Enable [daily recording](docs/user-manual.md#daily-disk-recording) to compare readings and spot gaps. |
| A RAID array degraded or began rebuilding | Open [Storage](docs/user-manual.md#check-storage-and-raid) beside Network. Check remaining redundancy, rebuild progress and affected mounts and services. Open [RAID history](docs/user-manual.md#did-the-disk-get-worse-before-it-dropped-out) to see whether disk errors rose before a member dropped out. |
| A filesystem went read-only | [Storage incidents](docs/user-manual.md#investigate-a-storage-failure) puts ext4 and journal errors beside earlier disk, link and controller reports. Check [Backup evidence](docs/user-manual.md#check-backup-evidence) for rclone errors before taking action. |
| SSH or application traffic stopped | Check listening ports and their owners, review SSH authentication, and inspect local firewall rules, routes and NAT. Test a proposed firewall change locally without applying it. |
| DNS failed in a service or container | Check the service's resolver. Retained evidence and optional Docker IP recording can help identify the affected Compose replica even after an IP address is reused. |

## Start an investigation

Use Left and Right to switch sections and Enter to open details. In **Investigate**,
choose **Problems now**, **A selected period**, or **Before restart**. Start with
the investigation answer and **First check** when one is available. Open
**All evidence and coverage** for original records and gaps. Use `F6` to copy
the highlighted row.

The same tools are available from the CLI.

```sh
faultlens investigate --mode before-restart  # Inspect the previous visible boot
faultlens service --unit ssh.service         # Inspect service state and retained logs
faultlens ports --details                   # Review local listener and firewall evidence
faultlens investigate --save-summary ./incident.txt  # Save a short incident summary
```

FaultLens runs locally, uses your existing permissions and is read-only by default.
It reports missing logs or recordings and shows when a cause is uncertain. Docker
IP recording, RAID identity recording, disk history and local HTTP checks are opt-in. Use `--json` on supported CLI
commands for structured output.

[User manual](docs/user-manual.md) · [Terminal reference](docs/tui.md) · [CLI reference](docs/cli-reference.md) ·
[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

Licensed under [GPL-3.0-or-later](LICENSE). See the [bundled dependency licenses](docs/third-party.md).
