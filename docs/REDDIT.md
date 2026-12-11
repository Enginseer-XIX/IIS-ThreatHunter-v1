# IISNemes / ASP.NET webshell incident: lessons learned and PowerShell triage toolkit

We recently investigated repeated Microsoft Defender IISNemes detections on an internet-facing IIS/ASP.NET server. One thing worth sharing: successful remediation messages did not necessarily mean the incident was over.

We found suspicious IIS log markers, generated VB files and compiled DLLs in Temporary ASP.NET Files, and a subsequent MSIL webshell detection with Defender reporting execution. We also found an aborted full scan that looked recent in the summary status fields.

Our immediate response included taking the affected IIS application offline, disabling autostart, restricting network exposure, blocking verified hostile addresses and reviewing persistence and Defender telemetry. We are not claiming a confirmed CVE or completed eradication.

I put together a PowerShell 5.1 triage toolkit to automate the initial checks and provide an opt-in containment script with WhatIf support. It is an initial release, not a replacement for EDR or forensic investigation. No customer data or real IP addresses are included.

Repository: https://github.com/Enginseer-XIX/IIS-ThreatHunter-v1

I'd appreciate feedback from other Windows/IIS administrators, particularly on detection coverage and safe recovery workflows.
