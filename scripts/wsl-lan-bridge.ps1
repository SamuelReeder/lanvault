param(
    [int]$Port = 8443,
    [switch]$Remove
)

$ruleName = "LanVault-WSL-Private-$Port"

if ($Remove) {
    netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$Port | Out-Null
    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    Write-Host "Removed WSL2 portproxy and Private firewall rule for port $Port." -ForegroundColor Green
    exit 0
}

$wslIp = (wsl hostname -I).Trim().Split(" ")[0]
if (-not $wslIp) {
    Write-Error "Could not detect WSL2 IP address. Make sure WSL is running."
    exit 1
}

$winIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.IPAddress -match '^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' -and
    $_.InterfaceAlias -notmatch 'vEthernet|WSL|Loopback|Docker'
} | Select-Object -First 1 -ExpandProperty IPAddress)

netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$Port 2>$null | Out-Null
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=$Port connectaddress=$wslIp connectport=$Port

Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName $ruleName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Port `
    -Profile Private `
    -RemoteAddress LocalSubnet | Out-Null

Write-Host "WSL2 LAN Bridge active (Private LocalSubnet ONLY):" -ForegroundColor Green
Write-Host "  Windows LAN : https://$winIp`:$Port  -->  WSL2 $wslIp`:$Port"
Write-Host "  Start LanVault inside WSL with:"
Write-Host "    ./target-wsl/release/lanvault --port $Port --advertise-ip $winIp" -ForegroundColor Cyan
Write-Host "  To remove later: .\scripts\wsl-lan-bridge.ps1 -Port $Port -Remove"
