param(
    [int]$Port = 8443,
    [switch]$Remove
)

$ruleName = "LanVault-Private-LAN-$Port"

if ($Remove) {
    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    Write-Host "Removed Windows Firewall rule '$ruleName'." -ForegroundColor Green
    exit 0
}

Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName $ruleName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Port `
    -Profile Private `
    -RemoteAddress LocalSubnet | Out-Null

Write-Host "Allowed TCP port $Port on PRIVATE LocalSubnet ONLY (blocked on Public Wi-Fi)." -ForegroundColor Green
Write-Host "To remove later: .\scripts\allow-firewall-private.ps1 -Port $Port -Remove"
