# KernelWatch — Linux Endpoint Behavior & Rootkit Indicator Hunter

KernelWatch is a **read-only, defensive endpoint auditing project**. It inventories Linux processes, loaded kernel modules, selected critical binaries, and selected security configuration files. It compares two snapshots and produces JSON and HTML reports highlighting changes that deserve investigation.

> This is an educational triage tool, not a rootkit detector or antivirus. It cannot prove compromise, and a clean report does not rule out malware.

## Features
- Linux `/proc` process inventory: PID, parent PID, name, UID, command line, executable path (where readable).
- Loaded kernel module inventory from `/proc/modules`.
- SHA-256 and metadata inventory for explicitly selected critical binaries.
- Metadata and SHA-256 inventory for selected security configuration files; file contents are not printed.
- Baseline comparison, explainable severity labels, and a simple 0–100 triage score.
- JSON and HTML reports; no network access, process termination, module changes, or remediation.

## Requirements
- Python 3.9+
- Live collection requires Linux (Ubuntu, Debian, Fedora, or a Linux VM). Windows users can use WSL2 with a Linux distribution.
- Demo comparison and tests run on Windows, macOS, and Linux.
- No runtime third-party dependencies.

## Install
```bash
python -m venv .venv
```
Activate it:

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```
**Linux/macOS**
```bash
source .venv/bin/activate
```
Then:
```bash
python -m pip install -e ".[dev]"
```

## Try the demo (works on Windows too)
```bash
kernelwatch demo --out reports
```
If the command is not found, use:
```bash
python -m kernelwatch.cli demo --out reports
```
Open `reports/kernelwatch-report.html` in your browser. The JSON report is beside it.

## Collect a live Linux snapshot
Run from the project root on Linux/WSL2:
```bash
kernelwatch snapshot --out snapshots/first.json
```
Collect another snapshot later:
```bash
kernelwatch snapshot --out snapshots/second.json
kernelwatch compare snapshots/first.json snapshots/second.json --out reports
```
To monitor a different, explicit list of files:
```bash
kernelwatch snapshot --binary /usr/bin/ssh --binary /usr/bin/sudo --config /etc/passwd --config /etc/group --out snapshots/custom.json
```
Some process and file details may be unavailable without elevated permissions. Start without `sudo`; only use elevated privileges if you understand why broader visibility is needed.

## Tests
```bash
pytest -q
```

## How to interpret results
- Added kernel modules are high severity because unexpected kernel code deserves careful validation.
- Changed or removed monitored binaries/configuration are high severity.
- New processes are low severity by default; process presence alone is not malicious.
- The score is a triage aid, not a probability of compromise. Review evidence and compare with approved change records.

## Safety and privacy
KernelWatch does not kill processes, load/unload modules, modify system files, or send data anywhere. Process command lines and executable paths can contain sensitive information; keep snapshots private and do not commit real host snapshots to a public repository.

## Project structure
```text
kernelwatch/
  kernelwatch/       Python package
  sample_data/       Synthetic demo snapshots
  tests/             Automated tests
  docs/              Design and investigation notes
```

## MITRE ATT&CK learning links
- [T1014 — Rootkit](https://attack.mitre.org/techniques/T1014/)
- [T1547 — Boot or Logon Autostart Execution](https://attack.mitre.org/techniques/T1547/)
- [T1068 — Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/)

These are learning references, not claims that every finding maps to an ATT&CK technique.

## GitHub publishing
1. Create a new public repository named `kernelwatch`.
2. Extract this ZIP on your laptop.
3. Open a terminal in the extracted `kernelwatch` folder.
4. Run `git init`, `git add .`, `git commit -m "Initial KernelWatch project"`.
5. Add your GitHub repository as `origin`, then run `git branch -M main` and `git push -u origin main`.
6. Keep real endpoint snapshots out of GitHub. The included sample data is synthetic.
