# Advanced IIS triage (v1.1 development)

Community feedback prompted these additions. They are investigative leads, not proof of ViewState exploitation.

- MachineKey assessment inspects discovered application-root web.config, applicationHost.config and .NET 4 machine.config files plus explicit AdditionalConfigPaths. It reports explicit keys and repeated complete pairs within inspected files, never raw key values or key fingerprints. It does not resolve inheritance, protected sections, external configuration, nested web.config or public key databases. Review these manually. Rotate compromised keys from a trusted system with application-owner approval; coordinate web farms and expect session/token invalidation.
- Application events 1309 and 1316 from ASP.NET providers are collected for manual correlation; neither ID alone proves exploitation.
- HTTPERR records are collected from the default directory or HttpErrRoots. Records are private. Verify custom HTTP.sys logging locations, retention and time zone.
- Optional ConfigBaseline accepts a trusted JSON array of objects with Path and SHA256 properties. Generate on a known-good system using Get-FileHash -Algorithm SHA256; map paths to the target before use. Whole-file drift is not proof of rogue modules. Compare changed files locally against trusted copies, especially handlers and modules. Never upload configuration files.
- Optional volatile evidence: before stopping an affected pool, if safe and authorized, identify its worker PID using IIS Manager Worker Processes. Use an approved forensic acquisition tool or elevated Task Manager Details > w3wp.exe > Create dump file. Record PID, pool, time and SHA256; move the dump to restricted encrypted evidence storage. Dumps may contain credentials, session tokens and customer data and can briefly affect the worker. Do not delay urgent isolation. No automatic memory acquisition is implemented.

Example:

    .\Invoke-IISHunt.ps1 -Days 7 -ConfigBaseline C:\Restricted\baseline.json -AdditionalConfigPaths C:\Example\web.config

Review private coverage and raw evidence locally. Do not commit evidence, baseline files or dumps. New collectors require Windows lab validation before release.
