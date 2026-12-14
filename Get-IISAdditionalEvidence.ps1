# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
#requires -Version 5.1
function Read-IISHuntXml([string]$Path) {
    $settings=New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing='Prohibit'
    $settings.XmlResolver=$null
    $reader=[System.Xml.XmlReader]::Create($Path,$settings)
    try {
        $doc=New-Object System.Xml.XmlDocument
        $doc.XmlResolver=$null
        $doc.Load($reader)
        return ,$doc
    } finally {$reader.Dispose()}
}
function Get-IISHuntConfigAssessment([string[]]$Paths) {
    $seen=@{}
    $rows=@(foreach($path in ($Paths | Sort-Object -Unique)){
        try {
            $doc=Read-IISHuntXml $path
            foreach($node in $doc.SelectNodes('//machineKey')){
                $v=$node.GetAttribute('validationKey')
                $d=$node.GetAttribute('decryptionKey')
                $explicit=($v -and $v -notmatch '^AutoGenerate(?:,|$)') -or ($d -and $d -notmatch '^AutoGenerate(?:,|$)')
                $pair=$null
                if($v -and $d -and $v -notmatch '^AutoGenerate(?:,|$)' -and $d -notmatch '^AutoGenerate(?:,|$)'){
                    $pair=$v.ToUpperInvariant()+'|'+$d.ToUpperInvariant()
                    $seen[$pair]=1+[int]$seen[$pair]
                }
                [pscustomobject]@{Path=$path;ExplicitKey=[bool]$explicit;ExternalSource=[bool]$node.GetAttribute('configSource');Pair=$pair;Status='Read'}
            }
        } catch {[pscustomobject]@{Path=$path;ExplicitKey=$false;ExternalSource=$false;Pair=$null;Status='Unreadable'}}
    })
    foreach($row in $rows){
        [pscustomobject]@{Path=$row.Path;ExplicitKey=$row.ExplicitKey;ExternalSource=$row.ExternalSource;RepeatedPair=[bool]($row.Pair -and $seen[$row.Pair] -gt 1);Status=$row.Status}
    }
}
function Compare-IISHuntConfig([string[]]$Paths,[string]$BaselinePath) {
    $baseline=Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json
    foreach($path in ($Paths | Sort-Object -Unique)){
        $entry=@($baseline | Where-Object {$_.Path -eq $path})
        $status='NotInBaseline'
        if($entry.Count -eq 1){
            if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq $entry[0].SHA256){$status='Match'}else{$status='Changed'}
        }
        [pscustomobject]@{Path=$path;Status=$status}
    }
    foreach($entry in $baseline){if($entry.Path -notin $Paths){[pscustomobject]@{Path=$entry.Path;Status='NotCollected'}}}
}
function Get-IISHuntHttpErrors([string[]]$Roots,[datetime]$Since) {
    foreach($root in $Roots){
        Get-ChildItem -LiteralPath $root -File -Filter '*.log' | Where-Object LastWriteTime -ge $Since | ForEach-Object {
            Get-Content -LiteralPath $_.FullName | Where-Object {$_ -and -not $_.StartsWith('#')} | ForEach-Object {
                $parts=$_ -split '\s+'
                if($parts.Count -ge 2){
                    $stamp=[datetime]::MinValue
                    if([datetime]::TryParseExact(($parts[0]+' '+$parts[1]),'yyyy-MM-dd HH:mm:ss',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$stamp) -and $stamp -ge $Since){[pscustomobject]@{Line=$_}}
                }
            }
        }
    }
}
