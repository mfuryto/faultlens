# FaultLens

**Troubleshoot Linux servers from a terminal or the command line.**

FaultLens brings system measurements, the journal and existing recordings into one
investigation. It shows what happened, which explanations the evidence supports,
and what to check first. You can open the original records behind a finding.

[![Security baseline](https://github.com/mfuryto/faultlens/actions/workflows/security-baseline.yml/badge.svg?branch=main)](https://github.com/mfuryto/faultlens/actions/workflows/security-baseline.yml)
[![CodeQL](https://github.com/mfuryto/faultlens/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/mfuryto/faultlens/actions/workflows/codeql.yml)

## Install

Save the `.deb` from the [latest stable release](https://github.com/mfuryto/faultlens/releases/latest)
as `faultlens.deb`, then install it and open the terminal workspace.

```sh
sudo apt install ./faultlens.deb
faultlens
```

The package includes the terminal UI and is tested on Debian 12 and Ubuntu 24.04.
APT installs Python if needed. [Package guide](docs/debian-package.md)

## Investigate a problem

Use Left and Right to switch sections and Enter to open details. In **Investigate**,
choose **Problems now**, **A selected period**, or **Before restart**. Start with
the investigation answer and **First check** when one is available. Open
**All evidence and coverage** for original records and gaps.

- **System and services** show CPU, memory, disk and process activity, along with
  service failures, restarts and evidence of recovery. Existing Atop or Sysstat
  recordings can put a resource spike in context.
- **Network and DNS** show listener, route and firewall evidence. When retained
  records support it, FaultLens can link a DNS failure to a resolver and Docker
  Compose replica.

For the CLI, run `faultlens investigate` or `faultlens service --unit NAME.service`.
FaultLens runs locally and reads evidence with your existing permissions. Missing
records are shown as gaps, and collection such as Docker IP recording is opt-in.

[Terminal guide](docs/tui.md) · [CLI reference](docs/cli-reference.md) ·
[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

Licensed under [GPL-3.0-or-later](LICENSE). See the [bundled dependency licenses](docs/third-party.md).
