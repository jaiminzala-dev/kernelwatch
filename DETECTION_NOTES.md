# Detection and investigation notes

## Why compare snapshots?
A single inventory is a point-in-time view. Comparing a known-good baseline with a later snapshot surfaces drift in kernel modules, processes, and selected security-sensitive files.

## Suggested analyst workflow
1. Create a baseline after patching and validating the host.
2. Store it securely with a timestamp and change-ticket reference.
3. Take a later snapshot using the same file selection.
4. Review each change; confirm package updates, admin actions, and maintenance tickets.
5. Escalate unexplained kernel-module or critical-file changes for deeper investigation.

## Limitations
- A compromised kernel can falsify procfs output.
- Process inventory is not behavioral telemetry and does not establish intent.
- File hashes only cover paths explicitly selected.
- Metadata and hash changes can be caused by legitimate updates.
- The risk score is a transparent heuristic, not a calibrated probability.
