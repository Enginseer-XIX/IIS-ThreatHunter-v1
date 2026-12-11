# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposableVM)
$ErrorActionPreference='Stop'
if(-not $DisposableVM){throw 'Disposable VM authorization required'}
Import-Module WebAdministration
$id='IISHuntTest-'+[guid]::NewGuid().ToString('N')
$root=Join-Path $env:TEMP $id
$ip='192.0.2.10'
$names=@("IISHunt-Inbound-$ip","IISHunt-Outbound-$ip")
foreach($name in $names){if(Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue){throw 'Existing test rule; refusing to modify it'}}
$port=49179
if(Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue){throw 'Test port already in use'}
if(@(Get-WebBinding | Where-Object {$_.bindingInformation -match (':'+$port+':')}).Count){throw 'Test binding already exists'}
$script=Join-Path $PSScriptRoot 'Invoke-IISContain.ps1'
function Assert($Condition,$Message){if(-not $Condition){throw $Message};Write-Host "PASS: $Message"}
function CheckRules($Expected){
 foreach($name in $names){
  $rules=@(Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
  Assert ($rules.Count -eq $Expected) "Rule count $name = $Expected"
  if($Expected){
   Assert ($rules[0].Enabled -eq 'True' -and $rules[0].Action -eq 'Block') "Rule enabled and blocking: $name"
   Assert (@(($rules[0] | Get-NetFirewallAddressFilter).RemoteAddress) -contains $ip) "Rule address: $name"
  }
 }
}
try {
 New-Item -ItemType Directory -Path $root | Out-Null
 New-WebAppPool -Name $id | Out-Null
 New-Website -Name $id -PhysicalPath $root -IPAddress '127.0.0.1' -Port $port -ApplicationPool $id | Out-Null
 Set-ItemProperty -LiteralPath "IIS:\Sites\$id" -Name serverAutoStart -Value $true
 Set-ItemProperty -LiteralPath "IIS:\AppPools\$id" -Name autoStart -Value $true
 if((Get-WebsiteState -Name $id).Value -ne 'Started'){Start-Website -Name $id}
 if((Get-WebAppPoolState -Name $id).Value -ne 'Started'){Start-WebAppPool -Name $id}
 & $script -RemoteIP $ip -Site $id -Pool $id -WhatIf
 CheckRules 0
 Assert ((Get-WebsiteState -Name $id).Value -eq 'Started') 'WhatIf preserves website state'
 Assert ((Get-WebAppPoolState -Name $id).Value -eq 'Started') 'WhatIf preserves pool state'
 Assert ([bool](Get-ItemProperty -LiteralPath "IIS:\Sites\$id" -Name serverAutoStart).Value) 'WhatIf preserves site autostart'
 Assert ([bool](Get-ItemProperty -LiteralPath "IIS:\AppPools\$id" -Name autoStart).Value) 'WhatIf preserves pool autostart'
 foreach($iteration in 1,2){
  & $script -RemoteIP $ip -Site $id -Pool $id -Confirm:$false
  CheckRules 1
  Assert ((Get-WebsiteState -Name $id).Value -eq 'Stopped') 'Website stopped'
  Assert ((Get-WebAppPoolState -Name $id).Value -eq 'Stopped') 'Pool stopped'
  Assert (-not (Get-ItemProperty -LiteralPath "IIS:\Sites\$id" -Name serverAutoStart).Value) 'Site autostart disabled'
  Assert (-not (Get-ItemProperty -LiteralPath "IIS:\AppPools\$id" -Name autoStart).Value) 'Pool autostart disabled'
 }
} finally {
 foreach($name in $names){Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Continue}
 if(Test-Path -LiteralPath "IIS:\Sites\$id"){Remove-Website -Name $id -ErrorAction Continue}
 if(Test-Path -LiteralPath "IIS:\AppPools\$id"){Remove-WebAppPool -Name $id -ErrorAction Continue}
 if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Continue}
}
CheckRules 0
Assert (-not (Test-Path -LiteralPath "IIS:\Sites\$id")) 'Test site removed'
Assert (-not (Test-Path -LiteralPath "IIS:\AppPools\$id")) 'Test pool removed'
Write-Host 'Containment assertions passed. Effective packet filtering requires separate verification.'
