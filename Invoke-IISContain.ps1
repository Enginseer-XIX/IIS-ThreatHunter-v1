# Author: Gene Cagel
# Licensed under MIT; see LICENSE.
#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param([string[]]$RemoteIP=@(),[string]$Site,[string]$Pool,[switch]$FullScan)
$ErrorActionPreference='Stop'
foreach($address in $RemoteIP){$parsed=$null; if($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or -not [Net.IPAddress]::TryParse($address,[ref]$parsed) -or $parsed.ToString() -ne $address -or $address -eq '0.0.0.0'){throw 'Supply explicit canonical IPv4 addresses only.'}}
if($Site -or $Pool){Import-Module WebAdministration; if($Site){Get-Item -LiteralPath "IIS:\Sites\$Site" | Out-Null}; if($Pool){Get-Item -LiteralPath "IIS:\AppPools\$Pool" | Out-Null}}
foreach($address in $RemoteIP){foreach($direction in @('Inbound','Outbound')){if($PSCmdlet.ShouldProcess($address,"Block $direction")){$ruleName="IISHunt-$direction-$address"; $existing=Get-NetFirewallRule -Name $ruleName -PolicyStore PersistentStore -ErrorAction SilentlyContinue; if($existing){$existing | Set-NetFirewallRule -Enabled True -Direction $direction -Action Block -Profile Any -Protocol Any -RemoteAddress $address | Out-Null}else{New-NetFirewallRule -Name $ruleName -DisplayName "IISHunt $direction $address" -Direction $direction -RemoteAddress $address -Action Block -Protocol Any -Profile Any | Out-Null}}}}
if($Site -and $PSCmdlet.ShouldProcess($Site,'Disable IIS site autostart and stop site')){Set-ItemProperty -LiteralPath "IIS:\Sites\$Site" -Name serverAutoStart -Value $false; if((Get-WebsiteState -Name $Site).Value -ne 'Stopped'){Stop-Website -Name $Site}}
if($Pool -and $PSCmdlet.ShouldProcess($Pool,'Disable IIS pool autostart and stop pool')){Set-ItemProperty -LiteralPath "IIS:\AppPools\$Pool" -Name autoStart -Value $false; if((Get-WebAppPoolState -Name $Pool).Value -ne 'Stopped'){Stop-WebAppPool -Name $Pool}}
if($FullScan -and $PSCmdlet.ShouldProcess('Microsoft Defender','Update signatures and request full scan')){Update-MpSignature; Start-MpScan -ScanType FullScan}
