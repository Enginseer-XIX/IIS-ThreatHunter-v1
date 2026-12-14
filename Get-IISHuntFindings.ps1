# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
#requires -Version 5.1
function Get-IISHuntFindings {
    param([System.Collections.IDictionary]$Evidence)
    function Finding($Severity,$Code,$Count,$Advice) {
        [pscustomobject]@{Severity=$Severity;Code=$Code;Count=$Count;Recommendation=$Advice}
    }
    foreach($key in $Evidence.Keys) {
        if($Evidence[$key] -is [System.Collections.IDictionary] -and $Evidence[$key].Contains('Error')) {
            Finding 'Unknown' 'COLLECTION_ERROR' 1 'Review private collection errors and obtain missing telemetry.'
        }
    }
    if($Evidence.Coverage -is [System.Collections.IDictionary]){
        $missing=@($Evidence.Coverage.Values | Where-Object {$_ -eq 'Unavailable'})
        if($missing.Count){Finding 'Unknown' 'COLLECTOR_UNAVAILABLE' $missing.Count 'Review coverage; unavailable telemetry is not a clean result.'}
    }
    $active=@($Evidence.Threats | Where-Object {$_.IsActive -eq $true})
    $executed=@($Evidence.Threats | Where-Object {$_.DidThreatExecute -eq $true})
    if($active.Count){Finding 'Critical' 'ACTIVE_THREAT' $active.Count 'Isolate host and preserve evidence.'}
    if($executed.Count){Finding 'High' 'EXECUTION_REPORTED' $executed.Count 'Investigate scope and assess trusted rebuild; historical flag is not proof of current execution.'}
    $hits=@($Evidence.LogHits | Where-Object {$_.Line})
    if($hits.Count){Finding 'Medium' 'IIS_MARKER' $hits.Count 'Correlate requests with Defender and EDR; markers alone do not establish compromise.'}
    $workers=@($Evidence.Processes | Where-Object {$_.Name -eq 'w3wp.exe'})
    $children=@(foreach($p in $Evidence.Processes){
        if($p.Name -match '^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$'){
            foreach($w in $workers){
                if($p.ParentProcessId -eq $w.ProcessId -and $p.CreationDate -and $w.CreationDate -and $p.CreationDate -ge $w.CreationDate){$p;break}
            }
        }
    })
    if($children.Count){Finding 'High' 'IIS_CHILD_PROCESS' $children.Count 'Review process ancestry and command lines in private evidence; legitimate activity is possible.'}
    $events=@($Evidence.DefenderEvents | Where-Object {$_.Id -in 1000,1001,1002,1005} | Sort-Object -Property @{Expression={ $_.TimeCreated }})
    $scans=@{}
    foreach($e in $events){
        if($e.Message -match '(?i)Scan ID\s*:\s*\{?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})'){
            $scanId=$Matches[1]
            $previous=$scans[$scanId]
            if(-not $previous -or $e.TimeCreated -gt $previous.TimeCreated -or ($e.TimeCreated -eq $previous.TimeCreated -and $e.Id -ne 1000)){
                $scans[$scanId]=@{Id=[int]$e.Id;TimeCreated=$e.TimeCreated}
            }
        }
    }
    $unfinished=@(foreach($scanId in $scans.Keys){if($scans[$scanId].Id -in 1000,1002,1005){$scanId}})
    if($unfinished.Count){Finding 'Medium' 'SCAN_NOT_CONFIRMED' $unfinished.Count 'Review scan IDs and verify a completed full scan.'}
    if(-not $scans.Count){Finding 'Unknown' 'SCAN_TELEMETRY' 1 'No parseable scan IDs; verify manually, including localized logs.'}
    $off=@($Evidence.Firewall | Where-Object {$_.Enabled -eq $false})
    if($off.Count){Finding 'High' 'FIREWALL_DISABLED' $off.Count 'Review effective firewall policy and network isolation.'}
    foreach($rule in @(
        @{Code='MACHINEKEY_EXPLICIT';Rows=@($Evidence.MachineKeyAssessment | Where-Object ExplicitKey);Advice='Review explicit keys for exposure and approved sharing; rotate from a trusted system if compromised.'},
        @{Code='MACHINEKEY_REPEATED';Rows=@($Evidence.MachineKeyAssessment | Where-Object RepeatedPair);Advice='Review repeated key pairs; legitimate web farm sharing is possible.'},
        @{Code='CONFIG_DRIFT';Rows=@($Evidence.ConfigBaseline | Where-Object Status -eq 'Changed');Advice='Compare against trusted configuration and review handlers and modules.'},
        @{Code='CONFIG_REVIEW_GAP';Rows=@($Evidence.MachineKeyAssessment | Where-Object {$_.Status -eq 'Unreadable' -or $_.ExternalSource})+@($Evidence.ConfigBaseline | Where-Object Status -in 'NotCollected','NotInBaseline');Advice='Review unreadable, external or missing configuration manually.'}
    )){
        if($rule.Rows.Count){Finding 'Medium' $rule.Code $rule.Rows.Count $rule.Advice}
    }
    Finding 'Informational' 'NO_CLEAN_VERDICT' 1 'No automated result establishes eradication or host integrity.'
}

function Get-IISHuntExitCode {
 param([object[]]$Findings,[System.Collections.IDictionary]$Coverage)
 if(@($Findings | Where-Object Severity -in @('Critical','High')).Count){return 2}
 if(@($Findings | Where-Object Severity -in @('Medium','Unknown')).Count -or @($Coverage.Values | Where-Object {$_ -ne 'Collected'}).Count){return 1}
 return 0
}
