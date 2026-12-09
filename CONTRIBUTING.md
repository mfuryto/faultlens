# Contributing

This public repository uses English for code, documentation, comments,
commits, branches, workflows, and pull requests. Faultlens is licensed under
GPL-3.0-or-later; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Contributions to
original project material are submitted under those same terms unless explicitly
agreed otherwise. Preserve notices and review third-party licensing before imports.

## Branch and review policy

Use only `staging` and `main`. Develop on `staging` and open a pull request to `main`.
Dependabot version PRs are paused to avoid creating extra branches; review alerts
and apply dependency updates manually on staging. Main requires a pull request and
passing baseline, Debian/Ubuntu package, analysis and CodeQL findings checks, and resolved conversations. Staging accepts
direct development pushes. Force pushes and branch deletion are blocked on both
branches. Merge the staging PR with a merge commit after the required checks pass.
Then fast-forward staging to that main commit so both branches share the same tip.
This is a solo-maintainer project: independent approval and code-owner approval
are not required. The maintainer or an explicitly authorized agent may merge a PR
only after all required checks pass. Do not bypass required checks.

Run the README checks before pushing, as the checkout owner. Unit tests, the
security scan and synthetic benchmarks do not need root. Review the entire diff and new dependency
or workflow provenance. Never commit real diagnostic data, secrets, local settings,
private hostnames, addresses, or unsanitized reports. `.gitignore` is only a convenience;
it cannot prevent forced additions or remove previously tracked data.

## Secure implementation requirements

- Separate collection, normalization, diagnostic rules, rendering, and optional changes.
- Default to read-only, unprivileged operation. Handle denied access as unavailable
  evidence, not an invitation to run the whole application as root.
- Require a preview and explicit confirmation of exact configuration changes;
  fail closed in noninteractive operation. Document backup, rollback, and audit behavior.
- Invoke trusted absolute executable paths with validated argv, `shell=False`, a
  controlled environment, timeouts, bounded output, and no implicit sudo or pagers.
- Treat command output, journal text, files, and terminal escape sequences as hostile.
  Bound parsing, neutralize terminal controls, and test malformed and truncated input.
- Provide full local administrator evidence views under existing access rights. Do
  not impose privacy-based masking of users, peers, ports or original messages;
  concise summaries must link to inspectable evidence. Escape terminal controls
  without destroying original values.
- Keep raw evidence local. Use private directories (0700), files (0600), restrictive
  umask, safe creation without following symlinks, explicit retention, and user-selected
  exports. Redaction is not proof of anonymity. No automatic upload or artifact export.
- Findings must retain source, time/boot identity, observation, reasoning, threshold,
  confidence, and limitations. A confirmed event is not necessarily a confirmed cause.
- Use synthetic fixtures and deterministic tests; never collect from the CI host.
  Sanitized recordings need a documented review and policy change before inclusion.
- Justify and inventory runtime dependencies and integrations, including licenses,
  provenance, supported versions, vulnerability review, and reproducibility strategy.
  Add a lock with hashes before installing Python dependencies in CI or releases.
- Document technical justification before adding a daemon, database, external service,
  or heavyweight dependency. The explicit loopback HTTP check is the only runtime
  network request. External network requests and telemetry are out of scope.

## CI changes

Workflows use JSON syntax (valid YAML) so a dependency-free parser can enforce a
narrow policy. Keep actions pinned to full verified commit SHAs. Only standard GitHub
hosted runners and explicit read-only tokens are allowed. Never use privileged PR
triggers, self-hosted runners, secrets, dynamic shell expressions, cache restoration,
artifact uploads or deployment in the baseline workflow. Dependency installation
is limited to the reviewed wheel-only, hash-locked frontend step in its isolated venv.
The separate pinned CodeQL workflow has only job-scoped `security-events: write`
to upload source-code analysis findings to GitHub; it does not collect diagnostic
reports. CodeQL tooling is a justified CI-only dependency, never a runtime dependency.
A broader workflow requires a reviewed policy change and negative tests.

The baseline scanner is heuristic, not a complete secret detector or malware audit.
Review scanner changes carefully: code in a PR can weaken its own checks, if administrative protections are bypassed. See the security checklist for administrative controls.

## Release maintenance

Keep the README concise and user-focused. Put commands in docs/cli-reference.md and
source/test/release procedures in docs/development.md. Do not discard acceptance
evidence or rewrite Git history as repository cleanup. Publish only a verified main
commit with the corresponding source/wheels and checksums; explicit owner release
authorization is required. See docs/release-readiness.md and CHANGELOG.md.
