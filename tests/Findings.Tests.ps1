# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
BeforeAll {
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'Get-IISHuntFindings.ps1')
}
Describe 'Findings' {
    It 'flags execution and never declares clean' {
        $r=@(Get-IISHuntFindings @{Threats=@(@{DidThreatExecute=$true})})
        $r.Code | Should -Contain 'EXECUTION_REPORTED'
        $r.Code | Should -Contain 'NO_CLEAN_VERDICT'
    }
    It 'does not expose raw log data' {
        $r=@(Get-IISHuntFindings @{LogHits=@(@{Line='synthetic-private-value'})})
        ($r | ConvertTo-Json) | Should -Not -Match 'synthetic-private-value'
        $r.Code | Should -Contain 'IIS_MARKER'
    }
    It 'flags collection failure' {
        (Get-IISHuntFindings @{Threats=@{Error='private error'}}).Code | Should -Contain 'COLLECTION_ERROR'
    }
    It 'flags aborted scan' {
        $e=@{Id=1002;TimeCreated=(Get-Date);Message='Scan ID: {11111111-1111-1111-1111-111111111111}'}
        (Get-IISHuntFindings @{DefenderEvents=@($e)}).Code | Should -Contain 'SCAN_NOT_CONFIRMED'
    }
}
