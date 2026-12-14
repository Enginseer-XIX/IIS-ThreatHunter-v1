# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([ValidateRange(1,90)][int]$Days=7,[string]$OutputDirectory=(Join-Path $env:LOCALAPPDATA ('IISHunt-'+[guid]::NewGuid())),[switch]$RmmExitCodes,[switch]$SanitizedExport,[string[]]$AdditionalConfigPaths=@(),[string]$ConfigBaseline,[string[]]$HttpErrRoots=@("$env:windir\System32\LogFiles\HTTPERR"),[string[]]$LogRoots=@("$env:SystemDrive\inetpub\logs\LogFiles"))
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Get-IISHuntFindings.ps1')
. (Join-Path $PSScriptRoot 'Get-IISAdditionalEvidence.ps1')
$since=(Get-Date).AddDays(-$Days)
New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null
$results=[ordered]@{}
$coverage=[ordered]@{}
function Collect($Name,[scriptblock]$Query,[bool]$Available=$true) {
 if(-not $Available){$results[$Name]=@();$coverage[$Name]='Unavailable';return}
 try { $results[$Name]=@(& $Query);$coverage[$Name]='Collected' } catch { $results[$Name]=@{Error=$_.Exception.Message};$coverage[$Name]='Failed' }
}
$hasIIS=[bool](Get-Module -ListAvailable WebAdministration)
$historyPath="$env:SystemDrive\inetpub\history"
function Events($Log,$Ids) {
 try { Get-WinEvent -FilterHashtable @{LogName=$Log;ID=$Ids;StartTime=$since} -ErrorAction Stop | Select-Object TimeCreated,Id,ProviderName,Message } catch { if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw} }
}
Collect DefenderStatus { Get-MpComputerStatus }
Collect Threats { Get-MpThreat }
Collect Detections { Get-MpThreatDetection }
Collect DefenderEvents { Events 'Microsoft-Windows-Windows Defender/Operational' @(1000,1001,1002,1005,1116,1117,1118,1119,2000,5007) }
Collect Processes { Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ParentProcessId,CreationDate,CommandLine,ExecutablePath }
Collect Connections { Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess }
Collect IIS { Import-Module WebAdministration; Get-Website | Select-Object Name,ID,State,PhysicalPath,ApplicationPool,serverAutoStart } $hasIIS
Collect Pools { Import-Module WebAdministration; Get-ChildItem IIS:\AppPools | Select-Object Name,State,autoStart } $hasIIS
Collect IISModules { Import-Module WebAdministration; Get-WebGlobalModule | Select-Object Name,Image } $hasIIS
Collect IISApplications { Import-Module WebAdministration; Get-WebApplication | Select-Object Path,PhysicalPath,ApplicationPool } $hasIIS
Collect IISHistory { Get-ChildItem "$env:SystemDrive\inetpub\history" -Directory | Select-Object Name,LastWriteTime } (Test-Path -LiteralPath $historyPath)
Collect LogHits { foreach($root in $LogRoots){ Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.log' | Where-Object LastWriteTime -ge $since | Select-String -Pattern 'nemesiis-go|X-NemesIIS' | Select-Object Path,LineNumber,Line } } ([bool]@($LogRoots | Where-Object {Test-Path -LiteralPath $_}).Count)
Collect ASPNETEvents { Events Application @(1309,1316) | Where-Object ProviderName -like 'ASP.NET*' }
$configPaths=@($AdditionalConfigPaths)
foreach($app in @($results.IIS)+@($results.IISApplications)){
    if($app.PhysicalPath){
        $root=[Environment]::ExpandEnvironmentVariables([string]$app.PhysicalPath)
        $path=Join-Path $root 'web.config'
        if(Test-Path -LiteralPath $path -PathType Leaf){$configPaths+=$path}
    }
}
foreach($path in @("$env:windir\System32\inetsrv\config\applicationHost.config","$env:windir\Microsoft.NET\Framework\v4.0.30319\Config\machine.config","$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config")){
    if(Test-Path -LiteralPath $path -PathType Leaf){$configPaths+=$path}
}
Collect MachineKeyAssessment { Get-IISHuntConfigAssessment $configPaths } ([bool]$configPaths.Count)
if($ConfigBaseline){Collect ConfigBaseline { Compare-IISHuntConfig $configPaths $ConfigBaseline }}
$existingHttpRoots=@($HttpErrRoots | Where-Object {Test-Path -LiteralPath $_ -PathType Container})
Collect HttpErr { Get-IISHuntHttpErrors $existingHttpRoots $since } ([bool]$existingHttpRoots.Count)

Collect Tasks { Get-ScheduledTask | Select-Object TaskName,TaskPath,State,@{N='Actions';E={@($_.Actions | Select-Object Execute,Arguments)}},@{N='RunAs';E={$_.Principal.UserId}} }
Collect Services { Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,StartName,PathName }
Collect ServiceEvents { Events System @(7045,7022,7024) }
Collect RunKeys { foreach($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')){ if(Test-Path $key){Get-ItemProperty $key} } }
Collect WmiSubscriptions { foreach($class in @('__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer','__FilterToConsumerBinding')){ Get-CimInstance -Namespace root/subscription -ClassName $class } }
Collect Updates { Get-HotFix | Select-Object HotFixID,InstalledOn }
Collect UpdateEvents { Events 'Microsoft-Windows-WindowsUpdateClient/Operational' @(19,20,25,31) }
Collect Firewall { Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled }
Collect CacheMetadata { foreach($arch in @('Framework','Framework64')){ $root=Join-Path $env:windir "Microsoft.NET\$arch\v4.0.30319\Temporary ASP.NET Files"; if(Test-Path $root){Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object LastWriteTime -ge $since | Select-Object FullName,Length,LastWriteTime} } }
$notes=@('No automated clean verdict. Preserve evidence and review collection errors.','Correlate IIS logs with Defender and EDR; log markers alone do not prove exploitation.','Verify full scan completion by matching scan IDs in event 1001; 1002 means aborted.','Review process ancestry, connections, persistence and patch status. Rebuild from trusted media if execution is confirmed or integrity cannot be established.')
if(@($results.Threats | Where-Object {$_.IsActive -or $_.DidThreatExecute}).Count){$notes+='URGENT: Defender reports active or executed threat; isolate and investigate.'}
if(@($results.LogHits | Where-Object {$_.Line}).Count){$notes+='IIS marker matches found; review source and request context.'}
$results['Recommendations']=$notes
$results['Coverage']=$coverage
$results | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'PRIVATE-evidence.json') -Encoding UTF8
$notes | Write-Output
Write-Host "Private evidence: $OutputDirectory (DO NOT publish)"

$findings=@(Get-IISHuntFindings -Evidence $results)
$summary=[ordered]@{SchemaVersion='2';Coverage=$coverage;Findings=$findings;Warning='Review before sharing. Counts may still identify an incident. No clean verdict.'}
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'PRIVATE-summary.json') -Encoding UTF8
$coverageRows=@(foreach($key in $coverage.Keys){[pscustomobject]@{Collector=$key;Status=$coverage[$key]}})
$coverageHtml=($coverageRows | ConvertTo-Html -Fragment) -join "`n"
$findings | ConvertTo-Html -Title 'IIS ThreatHunter findings' -Head '<style>body{font-family:Segoe UI,sans-serif;margin:2em;color:#172b40}table{border-collapse:collapse;width:100%}td,th{padding:8px;border:1px solid #ccd5df}th{background:#e8eef5;text-align:left}</style>' -PreContent "<h1>IIS ThreatHunter findings</h1><p>Review before sharing. No clean verdict.</p><h2>Collection coverage</h2>$coverageHtml<h2>Findings</h2>" | Set-Content -LiteralPath (Join-Path $OutputDirectory 'PRIVATE-summary.html') -Encoding UTF8
$findings | Format-Table Severity,Code,Count,Recommendation -Wrap

if($SanitizedExport){
 [ordered]@{SchemaVersion='1';Codes=@($findings.Code | Sort-Object -Unique);Warning='Manually review before disclosure; no host identifiers or counts included.'} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'PRIVATE-share-review.json') -Encoding UTF8
}
if($RmmExitCodes){exit (Get-IISHuntExitCode -Findings $findings -Coverage $coverage)}
