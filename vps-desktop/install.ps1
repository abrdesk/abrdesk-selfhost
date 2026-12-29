# abrdesk: open the desktop of your own Windows Server from another computer.
# Windows Server already has a desktop and its own Remote Desktop: this turns it on safely.
# Run in PowerShell as administrator:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Only 203.0.113.7] [-Undo]
#   -Only   let only this address (or several, or a range such as 203.0.113.0/24) connect
#   -Undo   put back the settings this script found
param([string[]]$Only, [switch]$Undo)
$ErrorActionPreference = 'Stop'

$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tcp = "$ts\WinStations\RDP-Tcp"
$state = 'HKLM:\SOFTWARE\abrdesk-desktop'   # only administrators can write here
$rule = 'abrdesk-desktop'
# the built-in Remote Desktop rules, by an id that is the same in every language of Windows
$group = '@FirewallAPI.dll,-28752'

# -File hands "a,b" over as one text
$Only = @($Only -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

function Stop-With($text) { Write-Host "error: $text" -ForegroundColor Red; exit 1 }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-With 'run this in PowerShell as administrator.' }

function Set-BuiltInRules($names) {
    Get-NetFirewallRule -Group $group -ErrorAction Stop | ForEach-Object {
        Set-NetFirewallRule -Name $_.Name -Enabled $(if ($names -contains $_.Name) { 'True' } else { 'False' }) -ErrorAction Stop
    }
}

if ($Undo) {
    if (-not (Test-Path $state)) { Stop-With 'there is nothing to undo.' }
    $old = (Get-ItemProperty $state).before | ConvertFrom-Json
    Set-BuiltInRules @($old.rules)
    Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Set-ItemProperty $tcp UserAuthentication $old.nla
    Set-ItemProperty $tcp SecurityLayer $old.layer
    Set-ItemProperty $ts fDenyTSConnections $old.deny
    Remove-Item $state -Recurse
    Write-Host 'The Remote Desktop settings are as they were before.'
    exit 0
}

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
if ($cv.InstallationType -eq 'Server Core') { Stop-With 'this is Windows Server Core, which has no desktop. Install the server again with "Desktop Experience".' }
if ($cv.InstallationType -ne 'Server') { Stop-With 'this script is for Windows Server.' }
if ([int]$cv.CurrentBuildNumber -lt 14393) { Stop-With 'this Windows Server is too old. Use 2016 or newer.' }

# keep what the first run found; a second run must not take our own settings for the old ones
if (-not (Test-Path $state)) {
    $before = @{
        deny  = (Get-ItemProperty $ts).fDenyTSConnections
        nla   = (Get-ItemProperty $tcp).UserAuthentication
        layer = (Get-ItemProperty $tcp).SecurityLayer
        rules = @(Get-NetFirewallRule -Group $group | Where-Object { $_.Enabled -eq 'True' } | ForEach-Object { $_.Name })
    } | ConvertTo-Json -Compress
    New-Item $state -Force | Out-Null
    New-ItemProperty $state -Name before -Value $before -PropertyType String | Out-Null
}

# Ask for the password before a session starts, over TLS only
Set-ItemProperty $tcp UserAuthentication 1
Set-ItemProperty $tcp SecurityLayer 2
$port = (Get-ItemProperty $tcp).PortNumber

# One rule of our own in place of the built-in ones, so that -Only really limits it.
# The new rule comes first: whoever runs this over Remote Desktop stays connected.
$from = if ($Only) { $Only } else { 'Any' }
# A wrong address stops here, with the rule that was there still in place.
if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule -Name $rule -LocalPort $port -RemoteAddress $from -ErrorAction Stop
} else {
    New-NetFirewallRule -Name $rule -DisplayName 'abrdesk desktop (Remote Desktop)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port -RemoteAddress $from -ErrorAction Stop | Out-Null
}
Set-BuiltInRules @()
Set-ItemProperty $ts fDenyTSConnections 0
Set-Service TermService -StartupType Automatic
Start-Service TermService

$up = $false
foreach ($i in 1..30) {
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) { $up = $true; break }
    Start-Sleep 1
}
if (-not $up) { Stop-With "Remote Desktop did not start on port $port." }

$ip = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress
Write-Host ''
Write-Host 'Ready. Open "Remote Desktop Connection" on your own computer (Mac and phone: the "Windows App") and connect to:'
Write-Host "  Address: ${ip}:$port"
Write-Host "  User:    $env:USERNAME, with the password you already use for this server"
Write-Host 'If that address is a private one, use the public address your provider gave you.'
$others = Get-NetFirewallPortFilter -PolicyStore ActiveStore -Protocol TCP | Where-Object { $_.LocalPort -contains "$port" } |
    Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Name -ne $rule }
if ($Only -and $others) {
    Write-Host "note: other firewall rules also let people in on port ${port}, so -Only does not limit it yet: $(($others.DisplayName | Select-Object -Unique) -join ', ')" -ForegroundColor Yellow
}
if (-not $Only) {
    Write-Host 'note: anyone on the internet can reach the sign-in and try passwords. Use a long password, or run this again with -Only and your own address.' -ForegroundColor Yellow
}
