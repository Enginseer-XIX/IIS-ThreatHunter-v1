# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
#requires -Version 5.1
[CmdletBinding()]
param([switch]$LiveReadOnly)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Get-IISHuntFindings.ps1')
$results=New-Object System.Collections.Generic.List[object]
function Test-Case([string]$Name,[scriptblock]$Check) {
    try {
        if(-not (& $Check)){throw 'Assertion failed'}
        $results.Add([pscustomobject]@{Test=$Name;Status='PASS';Detail=''})
    } catch {
        $results.Add([pscustomobject]@{Test=$Name;Status='FAIL';Detail=$_.Exception.Message})
    }
}
function Has-Code($Evidence,$Code) {
    @((Get-IISHuntFindings $Evidence) | Where-Object Code -eq $Code).Count -gt 0
}
$now=Get-Date
$scan='Scan ID: {11111111-1111-1111-1111-111111111111}'
Test-Case 'No critical finding on empty fixture' { -not @((Get-IISHuntFindings @{}) | Where-Object Severity -eq Critical).Count }
Test-Case 'No clean verdict' { Has-Code @{} 'NO_CLEAN_VERDICT' }
Test-Case 'Active threat' { Has-Code @{Threats=@(@{IsActive=$true})} 'ACTIVE_THREAT' }
Test-Case 'Historical execution' { Has-Code @{Threats=@(@{DidThreatExecute=$true})} 'EXECUTION_REPORTED' }
Test-Case 'IIS marker' { Has-Code @{LogHits=@(@{Line='synthetic marker'})} 'IIS_MARKER' }
Test-Case 'Collection error' { Has-Code @{Threats=@{Error='synthetic error'}} 'COLLECTION_ERROR' }
Test-Case 'Disabled firewall' { Has-Code @{Firewall=@(@{Enabled=$false})} 'FIREWALL_DISABLED' }
Test-Case 'Missing scan telemetry' { Has-Code @{} 'SCAN_TELEMETRY' }
Test-Case 'Aborted scan' { Has-Code @{DefenderEvents=@(@{Id=1002;TimeCreated=$now;Message=$scan})} 'SCAN_NOT_CONFIRMED' }
Test-Case 'Completed scan' { -not (Has-Code @{DefenderEvents=@(@{Id=1000;TimeCreated=$now;Message=$scan},@{Id=1001;TimeCreated=$now.AddSeconds(1);Message=$scan})} 'SCAN_NOT_CONFIRMED') }
Test-Case 'Completed scan with reversed event order' { -not (Has-Code @{DefenderEvents=@(@{Id=1001;TimeCreated=$now.AddSeconds(1);Message=$scan},@{Id=1000;TimeCreated=$now;Message=$scan})} 'SCAN_NOT_CONFIRMED') }
Test-Case 'Independent unfinished scan remains flagged' { Has-Code @{DefenderEvents=@(@{Id=1001;TimeCreated=$now;Message=$scan},@{Id=1000;TimeCreated=$now;Message='Scan ID: {22222222-2222-2222-2222-222222222222}'})} 'SCAN_NOT_CONFIRMED' }
Test-Case 'Suspicious child process' { Has-Code @{Processes=@(@{Name='w3wp.exe';ProcessId=100;CreationDate=$now},@{Name='cmd.exe';ParentProcessId=100;CreationDate=$now.AddSeconds(1)})} 'IIS_CHILD_PROCESS' }
Test-Case 'Reused PID not matched' { -not (Has-Code @{Processes=@(@{Name='w3wp.exe';ProcessId=100;CreationDate=$now},@{Name='cmd.exe';ParentProcessId=100;CreationDate=$now.AddSeconds(-1)})} 'IIS_CHILD_PROCESS') }
Test-Case 'Summary excludes synthetic private values' {
    $r=@(Get-IISHuntFindings @{LogHits=@(@{Line='PRIVATE-CANARY-123'})})
    (($r | ConvertTo-Json -Depth 5) -notmatch 'PRIVATE-CANARY-123') -and (($r | ConvertTo-Html) -join '' -notmatch 'PRIVATE-CANARY-123')
}
Test-Case 'RMM code 0 informational only' { (Get-IISHuntExitCode @(@{Severity='Informational'}) @{Test='Collected'}) -eq 0 }
Test-Case 'RMM code 1 medium' { (Get-IISHuntExitCode @(@{Severity='Medium'}) @{Test='Collected'}) -eq 1 }
Test-Case 'RMM code 1 coverage gap' { (Get-IISHuntExitCode @() @{Test='Unavailable'}) -eq 1 }
Test-Case 'RMM code 2 takes precedence' { (Get-IISHuntExitCode @(@{Severity='High'},@{Severity='Medium'}) @{Test='Failed'}) -eq 2 }
Test-Case 'All PowerShell files parse' {
    foreach($f in Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -Filter '*.ps1' -File){
        $tokens=$null;$errors=$null
        [System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$tokens,[ref]$errors) | Out-Null
        if($errors.Count){throw "Parse failure: $($f.Name)"}
    }
    $true
}
. (Join-Path $PSScriptRoot 'Get-IISAdditionalEvidence.ps1')
Test-Case 'Machine key reuse without raw key disclosure' {
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('IISHunt-fixture-'+[guid]::NewGuid())
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $paths=@(Join-Path $dir 'a.config';Join-Path $dir 'b.config')
        foreach($path in $paths){Set-Content -LiteralPath $path '<configuration><system.web><machineKey validationKey="SYNTHETIC-CANARY" decryptionKey="SYNTHETIC-OTHER"/></system.web></configuration>'}
        $rows=@(Get-IISHuntConfigAssessment $paths)
        ($rows.Count -eq 2) -and (@($rows | Where-Object RepeatedPair).Count -eq 2) -and (($rows | ConvertTo-Json) -notmatch 'SYNTHETIC-') -and (Has-Code @{MachineKeyAssessment=$rows} 'MACHINEKEY_REPEATED')
    } finally {Remove-Item -LiteralPath $dir -Recurse -Force}
}
Test-Case 'Configuration drift finding' { Has-Code @{ConfigBaseline=@(@{Status='Changed'})} 'CONFIG_DRIFT' }
Test-Case 'External configuration review gap' { Has-Code @{MachineKeyAssessment=@(@{ExternalSource=$true})} 'CONFIG_REVIEW_GAP' }
if($LiveReadOnly){
    if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Write-Error 'LiveReadOnly requires an elevated Windows PowerShell session.';exit 1}
    Test-Case 'Live collector and report generation' {
        $out=Join-Path ([IO.Path]::GetTempPath()) ('IISHunt-validation-'+[guid]::NewGuid())
        $fixture=Join-Path $out 'synthetic-logs'
        New-Item -ItemType Directory -Path $fixture -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $fixture 'synthetic.log') -Value 'synthetic nemesiis-go/1.0 PRIVATE-CANARY-123'
        & (Join-Path $PSScriptRoot 'Invoke-IISHunt.ps1') -Days 1 -OutputDirectory $out -LogRoots $fixture -SanitizedExport | Out-Host
        foreach($name in 'PRIVATE-evidence.json','PRIVATE-summary.json','PRIVATE-summary.html'){
            if(-not (Test-Path -LiteralPath (Join-Path $out $name))){throw "Missing $name"}
        }
        $summary=Get-Content -LiteralPath (Join-Path $out 'PRIVATE-summary.json') -Raw | ConvertFrom-Json
        Write-Host "Private live evidence retained at $out; review collection errors separately."
        $share=Get-Content -LiteralPath (Join-Path $out 'PRIVATE-share-review.json') -Raw
        if($share -match 'PRIVATE-CANARY-123'){throw 'Sanitized export leaked fixture'}
        if('IIS_MARKER' -notin $summary.Findings.Code){throw 'Synthetic log marker not detected'}
        @($summary.Findings | Where-Object Code -eq 'NO_CLEAN_VERDICT').Count -eq 1
    }
}
$results | Format-Table -AutoSize -Wrap
$failed=@($results | Where-Object Status -eq FAIL).Count
Write-Host "$($results.Count-$failed)/$($results.Count) passed. Synthetic checks do not validate live containment or establish host integrity."
if($failed){exit 1}
exit 0
