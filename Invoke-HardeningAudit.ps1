<#
.SYNOPSIS
    Read-only security configuration and hardening audit for Windows Server / Windows hosts.
.DESCRIPTION
    Inspects key local security settings including SMBv1 protocol status, Windows Defender Firewall
    profiles, local Administrators group membership, RDP Network Level Authentication (NLA),
    and legacy TLS 1.0/1.1 registry configurations. Outputs a structured object or JSON report.
.PARAMETER Json
    Outputs the audit findings in JSON format.
.EXAMPLE
    .\Invoke-HardeningAudit.ps1
.EXAMPLE
    .\Invoke-HardeningAudit.ps1 -Json | Out-File audit-report.json
#>

[CmdletBinding()]
param(
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

function Get-Smb1Status {
    $smbConfig = Get-SmbServerConfiguration
    if ($null -ne $smbConfig) {
        return [PSCustomObject]@{
            Check  = "SMBv1 Protocol Disabled"
            Status = if (-not $smbConfig.EnableSMB1Protocol) { "PASS" } else { "WARN" }
            Detail = "EnableSMB1Protocol = $($smbConfig.EnableSMB1Protocol)"
        }
    }
    return [PSCustomObject]@{
        Check  = "SMBv1 Protocol Disabled"
        Status = "INFO"
        Detail = "Unable to query SMB server configuration"
    }
}

function Get-FirewallStatus {
    $profiles = Get-NetFirewallProfile
    if ($null -ne $profiles) {
        $disabled = $profiles | Where-Object { -not $_.Enabled }
        return [PSCustomObject]@{
            Check  = "Windows Firewall Profiles Enabled"
            Status = if ($disabled.Count -eq 0) { "PASS" } else { "FAIL" }
            Detail = ($profiles | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ", "
        }
    }
    return [PSCustomObject]@{
        Check  = "Windows Firewall Profiles Enabled"
        Status = "INFO"
        Detail = "NetSecurity module unavailable"
    }
}

function Get-RdpNlaStatus {
    $rdpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
    $nlaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

    $fDenyTS = (Get-ItemProperty -Path $rdpPath -Name "fDenyTSConnections").fDenyTSConnections
    if ($fDenyTS -eq 1) {
        return [PSCustomObject]@{
            Check  = "RDP Network Level Authentication (NLA)"
            Status = "PASS"
            Detail = "RDP is disabled (fDenyTSConnections = 1)"
        }
    }

    $userAuth = (Get-ItemProperty -Path $nlaPath -Name "UserAuthentication").UserAuthentication
    return [PSCustomObject]@{
        Check  = "RDP Network Level Authentication (NLA)"
        Status = if ($userAuth -eq 1) { "PASS" } else { "FAIL" }
        Detail = "RDP enabled; UserAuthentication (NLA) = $userAuth"
    }
}

function Get-LegacyTlsStatus {
    $base = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
    $legacy = @("TLS 1.0", "TLS 1.1")
    $enabledProtocols = @()

    foreach ($proto in $legacy) {
        $serverKey = Join-Path $base "$proto\Server"
        if (Test-Path $serverKey) {
            $props = Get-ItemProperty -Path $serverKey
            if ($props.Enabled -eq 1 -or $props.DisabledByDefault -eq 0) {
                $enabledProtocols += $proto
            }
        }
    }

    return [PSCustomObject]@{
        Check  = "Legacy TLS 1.0 / 1.1 Server Hardening"
        Status = if ($enabledProtocols.Count -eq 0) { "PASS" } else { "WARN" }
        Detail = if ($enabledProtocols.Count -eq 0) { "No explicit legacy TLS server overrides enabled" } else { "Explicitly enabled: $($enabledProtocols -join ', ')" }
    }
}

function Get-LocalAdminAudit {
    $admins = Get-LocalGroupMember -Group "Administrators"
    if ($null -ne $admins) {
        $names = $admins | ForEach-Object { $_.Name }
        return [PSCustomObject]@{
            Check  = "Local Administrators Enumeration"
            Status = "INFO"
            Detail = "Count=$($names.Count) ($($names -join '; '))"
        }
    }
    return [PSCustomObject]@{
        Check  = "Local Administrators Enumeration"
        Status = "INFO"
        Detail = "Could not enumerate local Administrators group"
    }
}

$results = @(
    Get-Smb1Status
    Get-FirewallStatus
    Get-RdpNlaStatus
    Get-LegacyTlsStatus
    Get-LocalAdminAudit
)

$report = [PSCustomObject]@{
    Hostname  = $env:COMPUTERNAME
    Timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Findings  = $results
}

if ($Json) {
    $report | ConvertTo-Json -Depth 4
} else {
    Write-Host "`n=== Windows Security Baseline Audit: $($report.Hostname) ===" -ForegroundColor Cyan
    $results | Format-Table -AutoSize
}
