# Changelog

## 1.6.0

- Open Storage next to Network to check disks, Linux md arrays, remaining
  redundancy, rebuild progress and affected mounts and services.
- Compare saved SMART and NVMe readings across device renames. Optional user
  timers record disk health and RAID member identities. Both default to off.
- Investigate member losses, consistency checks, ext4 errors and journal
  failures alongside earlier I/O, controller, DMA and kernel evidence.
- Review local backup and rclone reports separately from restore verification.
- Include Ubuntu 26.04 in platform and package qualification alongside
  Debian 12 and Ubuntu 24.04.

## 1.5.0

- Investigate checks historical workload and service resources, service recovery,
  and DNS evidence, including the resolver and Docker Compose replica where the
  retained evidence supports attribution.
- Optional Docker recording preserves IP assignments and reports history gaps.
  Investigate checks network and endpoint identities when an IP is reused.
- DNS-only findings now show the first recommended check and its uncertainty
  directly in the Investigate workspace.

## 1.4.2

- Recognize the normal `bpftrace` shutdown output after a complete HTTP
  kernel trace. Keep incomplete traces and unexpected output inconclusive.

## 1.4.1

- Fix the local HTTP kernel trace program for Ubuntu 24.04's `bpftrace`
  0.20.2. The installed `faultlens verify-http-trace` command runs both
  shared-socket verification cases.

## 1.4.0

- Compare historical host and service baselines across workloads. Show
  invocation-level resource changes and recovery checks in Investigate.
- Add explicit loopback HTTP checks and optional bounded kernel tracing.
  Link supported response evidence to the socket owner's systemd invocation.
- Include both real shared-socket integration cases in the installed
  `faultlens verify-http-trace` command.

## 1.3.0

- Put the investigation answer and first check at the top. Open detailed
  coverage and measurements from one evidence entry.
- Add an explicit local Investigate summary export and a short comparison
  against contiguous recorded CPU execution intervals.

- Bring supported package, configuration and firewall changes into the
  incident explanation. Prioritize retained boot evidence and expose the
  first check with its original records.
- Add a read-only later-period service check that preserves the original
  incident and distinguishes manager events from functional verification.

- Align Investigate and unit-log time and boot scope, deduplicate journal evidence,
  and replay Atop in the incident window, including across midnight.
- Compare root-cause hypotheses using linked OOM, storage, service and network
  evidence. Show observed system changes and runtime events with original references.
- Add read-only firewall what-if analysis for NAT, forwarding, policy routing,
  packet marks and hairpin replies, including VLAN and bridge evidence.
- Compare captured IPv4 and IPv6 INPUT decisions and identify supported shadowed
  nftables rules. Show Firewalld runtime zones, policies, rich rules and named
  service definitions with explicit uncertainty.

## 1.2.2 — 2026-12-08

- Copy selected text with Ctrl+C and highlighted table rows with F6.
- Identify failed collection sources and show the known reason for the failure.
- Use the selected Investigate period for unit logs, including across boots.

## 1.2.1 — 2026-11-23

- Assess supported new-flow INPUT policy per port with rule order, chain control,
  source restrictions and explicit unresolved paths; keep Internet tests separate.
- Accept bounded nftables snapshots up to 192 KiB and report numeric reader limits.
- Preserve iptables multicall invocation names while executing trusted binaries.
- Align modal buttons in responsive colored toolbars with a selected-window state.

## 1.2.0 — 2026-11-22

- Add port accessibility investigation with dual-stack bindings, reported owners/
  services, conditional policy/default references, NAT/forwarding declarations,
  target-socket links and protocol-specific manual external-verification guidance.
  Local evidence never becomes a verified Internet-accessibility verdict.

- Add explicit read-only firewall/Fail2ban investigation in Network and CLI: active
  rule/default/set context, current jail thresholds and reported bans, qualified
  rule correspondence, retained logs and original-evidence navigation.

- Add paged SSH authentication statistics for boot/hour/day/selected periods, with
  explicit outcome counts, username/peer/time groups and original-record navigation
  in CLI and Network. Missing sources and bounded scans retain honest coverage.

- Accept native ss owner-column padding while preserving original rows and all
  collection bounds; reject unexpected controls and trailing non-padding fields.
- Assess addresses/routes independently from failed socket-owner/process sources,
  and explain missing tools, failed commands and rejected output in source views.
- Show the complete literal service message in the Evidence selection preview,
  rather than interpreting a single message as a list of characters.
- Return selections pinned from Evidence to the retained inquiry or last source,
  instead of linking back to Evidence itself. Existing pinned origins are preserved.

## 1.1.0 — 2026-11-22

- Investigate general system-service failures through reported results, exits/signals,
  concrete messages, surrounding logs and bounded follow-up periods.
- Inspect current process CPU/RSS, reported system-service associations and separate
  filesystem space/inode pressure with explicit partial/unavailable coverage.
- Add practical Network investigation: three short intervals, extended TCP/IPv6 UDP
  counters, local addresses/link state/routes and permitted socket owner/service context.
- Explain network pressure and possible scan/authentication/traffic patterns with
  actual peers/ports, alternatives and original records; attack/root cause remain unverified.
- Follow History report examples into a selected period, reuse inquiry findings in
  Signals and pin exact Evidence selections across tab visits and refreshes.
- Retain original query/partition provenance, explicit service/peer navigation subjects,
  cached source-access explanations and compatible saved user preferences.

Existing read-only defaults, local evidence handling, dependency locks and resource
budgets are preserved. No daemon, telemetry, automatic repair, capture or blocking.

## 1.0.1 — 2026-11-22

- Open failed service rows to inspect current system-manager state and retained
  current-boot unit messages without leaving the terminal workspace.
- Explain supported AppArmor parser/include and loader errors with original messages,
  source references and cautious next steps; keep all unclassified messages readable.
- Add `faultlens service --unit NAME.service` with readable, detailed and JSON output.

## 1.0.0 — 2026-11-19

Initial release of the local Linux troubleshooting workspace and CLI.

- Investigate problems now, a selected period across restarts, or events before restart.
- Review current resources, failed services, networks, sockets and reported login sessions.
- Inspect bounded journal findings, original records, existing Atop data and supported
  live/archived pstore fragments with explicit source limits and unknown causes.
- Navigate a keyboard-driven terminal interface with automatic source loading,
  readable explanations, saved per-user preferences and technical evidence details.
- Install a `.deb` with a private reviewed frontend and ordinary APT Python dependency
  resolution, without pip or virtual-environment setup on the target server.
- Provide reproducible source/package bundles, checksums, offline source reconstruction
  and isolated Debian/Ubuntu install, resource, upgrade and removal qualification.

No telemetry, daemon, automatic recording, configuration changes or privilege grants.
Whole-host security/CVE auditing and automatic repair are outside this release.
