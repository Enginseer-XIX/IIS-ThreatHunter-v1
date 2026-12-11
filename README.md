# IIS-ThreatHunter (preview)
Windows PowerShell 5.1 incident triage for authorized administrators. Not a forensic acquisition suite or a malware eradication guarantee. Test on a disposable Windows Server VM first. No network upload or embedded incident IPs.

## Usage
Run elevated in Windows PowerShell. Collect evidence before changing the host when feasible; isolate immediately if ongoing compromise demands it.

```powershell
.\Invoke-IISHunt.ps1 -Days 7
.\Invoke-IISContain.ps1 -RemoteIP 192.0.2.10 -Site 'ExampleSite' -Pool 'ExamplePool' -WhatIf
```
The address is documentation-only. Replace with independently verified hostile addresses. Remove WhatIf to apply with confirmation prompts. A shared pool can affect other applications. Ensure out-of-band access. Record original configuration before changes. Stable firewall rule names are intended to prevent duplicates; verify in the lab. FullScan is optional and may fail if a scan is already running. Never interpret an error as a clean result.

The collector writes PRIVATE-evidence.json outside the repository by default. It contains sensitive raw host data, including command lines, addresses and event messages. Do not upload it. Collection is read-only with respect to security configuration, but file enumeration and log reads can trigger AV or affect performance. Custom IIS log roots must be supplied with -LogRoots. Coverage is limited by retention, permissions and available modules. Review errors and missing telemetry. No automatic process killing, deletion, reboot, patch installation or service restoration.

## Response checklist
1. Isolate using EDR/network controls; remove public forwarding and restrict outbound access. IP blocks alone are insufficient. Preserve volatile data, logs and forensic disk/memory evidence as appropriate.
2. Collect and correlate Defender, EDR, IIS, process and network evidence. Review scheduled tasks, services, WMI, registry, accounts and lateral movement. Compare IIS configuration and application files with trusted baselines.
3. Stop affected sites and pools and disable autostart. Verify effective firewall rules in ActiveStore and external exposure from an authorized independent vantage point.
4. Update security intelligence and scan. Match Defender scan IDs: 1000 started, 1001 finished, 1002 aborted. Review remediation failures and new detections. Do not rely solely on FullScanAge or IsActive.
5. Identify the affected application and root cause; apply supported OS, .NET and vendor application updates. Verify installed updates against vendor advisories. Investigate update failures; do not disable security tools to force updates.
6. If execution is confirmed or integrity cannot be established, prefer rebuilding from trusted media and restoring validated data. Rotate exposed credentials and secrets from a clean system; investigate adjacent hosts and potential data access. Keep compromised applications offline until approved recovery and monitoring are in place.

See CASE-STUDY.md for anonymized observations and REDDIT.md for a draft post. The previous v0.2 revision passed synthetic and read-only Windows tests; the new revision requires retesting.

## v0.2 development preview
Keep Get-IISHuntFindings.ps1 alongside the collector. The collector now writes PRIVATE-summary.json and PRIVATE-summary.html with fixed finding codes, counts and recommendations, not raw host fields. Review even these summaries before sharing. Unknown means missing or unparseable telemetry, not safety. Live process ancestry is a snapshot, not historical EDR. Scan correlation currently supports English event messages and does not distinguish scan types; verify full scan manually. Windows CI runs syntax and synthetic Pester tests; this does not validate live containment. No automatic remediation is triggered by findings.

### Quick validation
Run `powershell.exe -NoProfile -File .\Test-IISHunt.ps1` from the extracted repository on Windows. No administrator rights or IIS needed for synthetic tests. Exit 0 means all assertions passed; exit 1 means failure. Optional `-LiveReadOnly` requires elevated Windows PowerShell and runs the actual collector, retaining private evidence in a temporary directory. It does not test containment or prove telemetry completeness. Use a disposable VM for live testing.

## v0.3 development preview
- Coverage distinguishes Collected, Unavailable and Failed. Collected does not guarantee completeness.
- LiveReadOnly now uses a temporary synthetic log root instead of production IIS logs to verify marker detection. Run the collector separately with normal log roots for actual host coverage.
- Optional -SanitizedExport writes PRIVATE-share-review.json containing fixed finding codes only. Review manually before disclosure.
- Optional -RmmExitCodes: 0 no elevated findings or coverage warnings (not a clean verdict), 1 medium/unknown or incomplete coverage, 2 high/critical. Unhandled runtime errors may also return 1. Use a separate PowerShell process.
- Run Test-IISContain.ps1 -DisposableVM only on an isolated disposable IIS VM with a snapshot and console access. It creates and removes a loopback test site, pool and documentation-address firewall rules, tests WhatIf and repeats containment. It does not test actual packet filtering or full scans. Inspect cleanup after failure.
- Before public release: review all repository history and artifacts for secrets and customer identifiers, obtain disclosure and licensing authorization, validate live containment and review CI results. No license has been granted yet.
