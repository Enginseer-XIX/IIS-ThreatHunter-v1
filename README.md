# IIS-ThreatHunter

**Windows IIS threat hunting, incident triage and controlled containment.**

[![Windows PowerShell tests](https://github.com/Enginseer-XIX/IIS-ThreatHunter-v1/actions/workflows/test.yml/badge.svg)](https://github.com/Enginseer-XIX/IIS-ThreatHunter-v1/actions/workflows/test.yml)

v1.1.0 development · Windows PowerShell 5.1 · Defensive security / DFIR

IIS-ThreatHunter collects local security telemetry, identifies investigative leads and produces structured reports for authorized Windows administrators. Detection does not automatically change security configuration. Containment is a separate, explicitly invoked operation.

## Architecture

```mermaid
flowchart TD
 A[Windows and IIS telemetry] --> B[Read-only collector]
 B --> C[Rule-based findings]
 B --> D[Private raw evidence]
 C --> E[HTML and JSON summary]
 C --> F[Optional RMM exit code]
 C --> G[Optional code-only export]
 H[Administrator authorization] --> I[Separate containment script]
 I --> J[Firewall rules and IIS shutdown]
```

## Coverage

| Area | Evidence or capability |
|---|---|
| IIS | Sites, pools, modules, applications, configuration history and log markers |
| Defender | Threats, detections, status and scan event correlation |
| Runtime | Process ancestry, TCP connections and ASP.NET cache metadata |
| Persistence | Scheduled tasks, services, Run keys and WMI subscriptions |
| Security posture | Effective firewall profile state, hotfix inventory and update events |
| Reporting | Private JSON evidence, HTML/JSON findings and optional code-only export |
| Containment | Explicit IP blocks, site/pool shutdown and autostart disabling |

## Quick start

Use an elevated Windows PowerShell 5.1 session on an authorized host. Download the repository, extract it and retain the scripts together.

```powershell
powershell.exe -NoProfile -File .\Invoke-IISHunt.ps1 -Days 7
powershell.exe -NoProfile -File .\Invoke-IISHunt.ps1 -Days 7 -RmmExitCodes
powershell.exe -NoProfile -File .\Test-IISHunt.ps1
```

Preview containment before applying it:

```powershell
.\Invoke-IISContain.ps1 -RemoteIP 192.0.2.10 -Site 'ExampleSite' -Pool 'ExamplePool' -WhatIf
```

The address is reserved for documentation. Substitute independently verified hostile addresses only. Removing WhatIf permits changes with confirmation prompts. Ensure console access and record original configuration; shared pools may affect other applications.

## Advanced triage (development)

See [advanced triage](docs/ADVANCED-TRIAGE.md) for machineKey assessment, ASP.NET events, HTTPERR collection, trusted configuration hash comparisons and optional manual worker memory acquisition. These additions are pending live validation.

## Example output

See [synthetic example report](examples/synthetic-report.md). No production evidence is included.

## RMM integration

| Exit | Meaning |
|---|---|
| 0 | No elevated findings or coverage warnings; not a clean verdict |
| 1 | Medium/unknown findings or incomplete coverage; runtime errors may also return 1 |
| 2 | High/critical findings |

Run in a separate PowerShell process. Review reports alongside exit codes.

## Evidence handling and limitations

Raw evidence includes sensitive host data and must never be published. The default output directory is outside the repository. HTML and JSON summaries may still reveal incident characteristics. Optional `-SanitizedExport` writes fixed finding codes only; manually review before disclosure.

Coverage states are Collected, Unavailable and Failed. Collected does not guarantee completeness. Log file selection uses modification time, not individual request timestamps; custom log roots require `-LogRoots`. Process ancestry is a live snapshot. Scan correlation supports English event messages and does not distinguish scan types. No automated clean verdict, automatic deletion, reboot, patch installation or recovery is provided.

## Validation

Prior Windows live detection: 17/17 assertions passed. Prior containment configuration and cleanup: 30/30 assertions passed. Live RMM high-severity exit returned 2. Synthetic regression tests now cover all three RMM classifications; consult CI for current results. Effective packet filtering and live exit paths 0/1 have not been verified. Run `Test-IISHunt.ps1 -LiveReadOnly` elevated on an authorized lab host; it uses synthetic log roots. Run `Test-IISContain.ps1 -DisposableVM` only on an isolated disposable IIS VM with snapshot and console access.

## Incident response guidance

1. Isolate using EDR/network controls; remove public forwarding and restrict outbound access. IP blocks alone are insufficient. Preserve volatile data, logs and forensic disk/memory evidence as appropriate.
2. Collect and correlate Defender, EDR, IIS, process and network evidence. Review scheduled tasks, services, WMI, registry, accounts and lateral movement. Compare IIS configuration and application files with trusted baselines.
3. Stop affected sites and pools and disable autostart. Verify effective firewall rules in ActiveStore and external exposure from an authorized independent vantage point.
4. Update security intelligence and scan. Match Defender scan IDs: 1000 started, 1001 finished, 1002 aborted. Review remediation failures and new detections. Do not rely solely on FullScanAge or IsActive.
5. Identify the affected application and root cause; apply supported OS, .NET and vendor application updates. Verify installed updates against vendor advisories. Investigate update failures; do not disable security tools to force updates.
6. If execution is confirmed or integrity cannot be established, prefer rebuilding from trusted media and restoring validated data. Rotate exposed credentials and secrets from a clean system; investigate adjacent hosts and potential data access. Keep compromised applications offline until approved recovery and monitoring are in place.

## Documentation

- [Anonymized case study](CASE-STUDY.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Author & maintainer

**Gene Cagel** — Senior Security Compliance Engineer

Security engineering, incident response, infrastructure security and defensive automation.

[GitHub: Enginseer-XIX](https://github.com/Enginseer-XIX)

## License

Licensed under the [MIT License](LICENSE).
