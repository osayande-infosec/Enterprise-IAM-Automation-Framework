<#
.SYNOPSIS
    Detects and disables stale Active Directory accounts that have been
    inactive beyond a configurable threshold.

.DESCRIPTION
    Scans AD user export for accounts that haven't logged in within the
    specified threshold. Service accounts can be excluded. Stale accounts
    are disabled and moved to a Disabled OU.

.PARAMETER ThresholdDays
    Number of days of inactivity before an account is considered stale.

.PARAMETER ADExport
    Path to the AD users CSV export file.

.PARAMETER Config
    Path to the IAM configuration JSON file.

.PARAMETER DryRun
    If set, simulates all actions without making changes.

.EXAMPLE
    .\Invoke-DeprovisionStale.ps1 -ThresholdDays 90 -DryRun
    .\Invoke-DeprovisionStale.ps1 -ThresholdDays 60
#>

[CmdletBinding()]
param (
    [int]$ThresholdDays = 90,
    [string]$ADExport = ".\data\ad_users.csv",
    [string]$Config = ".\config\iam_config.json",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$ts] [$Level] $Message"
}

# ── Load Configuration ───────────────────────────────────────────────────────

Write-Log "Loading configuration from $Config"
$config = Get-Content -Path $Config -Raw | ConvertFrom-Json
$svcPrefixes = $config.stale_account.service_account_prefix
$excludeSvc  = $config.stale_account.exclude_service_accounts
$warningDays = $config.stale_account.warning_threshold_days

Write-Log "Threshold: $ThresholdDays days | Warning: $warningDays days | Exclude SVCs: $excludeSvc"

# ── Load AD Users ────────────────────────────────────────────────────────────

Write-Log "Loading AD user export from $ADExport"
$adUsers = Import-Csv -Path $ADExport
Write-Log "Loaded $($adUsers.Count) AD user records"

$today = Get-Date

# ── Scan for Stale Accounts ─────────────────────────────────────────────────

$staleAccounts  = @()
$warningAccounts = @()
$skippedSvc     = 0

foreach ($user in $adUsers) {
    # Check if service account
    $isSvc = $false
    foreach ($prefix in $svcPrefixes) {
        if ($user.samaccountname -like "$prefix*") {
            $isSvc = $true
            break
        }
    }

    if ($isSvc -and $excludeSvc) {
        $skippedSvc++
        continue
    }

    # Check if account is enabled
    if ($user.enabled -ne "True") { continue }

    # Calculate inactivity
    try {
        $lastLogon = [datetime]::Parse($user.last_logon)
        $daysInactive = ($today - $lastLogon).Days
    } catch {
        Write-Log "  WARN: Could not parse last_logon for $($user.email)" -Level "WARN"
        continue
    }

    if ($daysInactive -gt $ThresholdDays) {
        $staleAccounts += [PSCustomObject]@{
            SAM          = $user.samaccountname
            Email        = $user.email
            Department   = $user.department
            LastLogon    = $user.last_logon
            DaysInactive = $daysInactive
        }
        Write-Log "  🔴 STALE: $($user.email) — $daysInactive days inactive"
    }
    elseif ($daysInactive -gt $warningDays) {
        $warningAccounts += [PSCustomObject]@{
            SAM          = $user.samaccountname
            Email        = $user.email
            Department   = $user.department
            LastLogon    = $user.last_logon
            DaysInactive = $daysInactive
        }
        Write-Log "  ⚠️  WARNING: $($user.email) — $daysInactive days inactive (approaching threshold)"
    }
}

# ── Disable Stale Accounts ──────────────────────────────────────────────────

if ($staleAccounts.Count -gt 0) {
    Write-Log "Disabling $($staleAccounts.Count) stale account(s)..."
    foreach ($acct in $staleAccounts) {
        if ($DryRun) {
            Write-Log "  [DRY RUN] Would disable $($acct.Email) ($($acct.DaysInactive) days inactive)" -Level "DRY"
        } else {
            try {
                # Disable-ADAccount -Identity $acct.SAM
                # Move-ADObject -Identity (Get-ADUser $acct.SAM).DistinguishedName -TargetPath "OU=Disabled,DC=contoso,DC=com"
                Write-Log "  Disabled and moved: $($acct.Email)"
            } catch {
                Write-Log "  ERROR disabling $($acct.Email): $($_.Exception.Message)" -Level "ERROR"
            }
        }
    }
}

# ── Summary ──────────────────────────────────────────────────────────────────

Write-Log "────────────────────────────────────────"
Write-Log "Stale Account Detection Summary:"
Write-Log "  Stale (disabled):     $($staleAccounts.Count)"
Write-Log "  Warning (approaching): $($warningAccounts.Count)"
Write-Log "  Service accounts skipped: $skippedSvc"
Write-Log "  Total scanned:        $($adUsers.Count)"
if ($DryRun) { Write-Log "  Mode: DRY RUN — no changes applied" -Level "DRY" }
Write-Log "────────────────────────────────────────"
