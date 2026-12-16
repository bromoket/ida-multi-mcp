# Self-hosted CI on the Xeon (added 2026-12-17)

`ci.yml` runs lint, tests and the build on the Xeon. The `release` job stays on GitHub's runners (it writes
releases), so release credentials never reach the Xeon. `claude.yml` and CodeQL stay on GitHub's runners.

**Labels**
- Linux: `[self-hosted, linux, x64, xeon, public]` (the shared, hardened `gha-public` account; one runner per repository)
- Windows: `[self-hosted, windows, x64, xeon, public]` (Windows Server 2025, a fresh VM per job)
- macOS: `[self-hosted, macos, x64, xeon, public]` (macOS Tahoe 26 on Intel, a fresh VM per job)

**Who runs where.** Pushes to `main` and pull requests from this repository's own branches run on the Xeon. A pull
request from a fork runs on GitHub's runners (`ubuntu-latest`, `windows-latest`, `macos-26-intel`), so nobody else's
code reaches the Xeon. Check names are the same either way: `test (linux|windows, pyX.Y)`, `test (macos, py3.13)`;
the branch ruleset requires `lint (undefined names)`, `test (linux, py3.12)` and `test (windows, py3.12)`.

**One job at a time.** Every CI job on the Xeon, from every repository, takes one host-wide slot, first come first
served. GitHub counts the wait against `timeout-minutes`, so jobs allow 120 minutes and steps keep tight limits.

**Windows and macOS: one fresh VM per job.** The Xeon's `gha-ephemeral` service boots the VM from a clean golden
disk through a throwaway overlay, registers a one-job runner for this repository and destroys the VM afterwards.
Nothing (files, caches, credentials) carries over between jobs or repositories.

**Linux jobs** run as `gha-public`: no sudo, no Docker, internet only (LAN and tailnet blocked), 8 GB / 6 CPUs.
