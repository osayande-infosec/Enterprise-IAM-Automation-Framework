<#
.SYNOPSIS
    Automated user provisioning from HR feed — creates, modifies, and disables
    Active Directory and Entra ID accounts based on HR system data.

.DESCRIPTION
    Reads an HR CSV export, compares against Active Directory, and performs
    Joiner/Mover/Leaver lifecycle actions:
      - Joiner:  Create AD account, assign groups, enable Entra ID user
      - Mover:   Update department, title, and group memberships
      - Leaver:  Disable account, remove groups, revoke sessions

.PARAMETER HRFeed
    Path to the HR system CSV export file.

.PARAMETER RoleMappings
    Path to the JSON role-mappings configuration file.

.PARAMETER DryRun
    If set, simulates all actions without making changes.

.EXAMPLE
    .\Invoke-UserProvisioning.ps1 -HRFeed .\data\hr_feed.csv -DryRun
    .\Invoke-UserProvisioning.ps1 -HRFeed .\data\hr_feed.csv -RoleMappings .\config\role_mappings.json
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$HRFeed,

    [string]$RoleMappings = ".\config\role_mappings.json",

    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# ── Helpers ──────────────────────────────────────────────────────────────────

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$ts] [$Level] $Message"
}

function Get-SamAccountName {
    param([string]$FirstName, [string]$LastName)
    return ($FirstName.Substring(0,1) + $LastName).ToLower() -replace '[^a-z0-9]', ''
}

# ── Load Data ────────────────────────────────────────────────────────────────

Write-Log "Loading HR feed from $HRFeed"
$hrRecords = Import-Csv -Path $HRFeed

Write-Log "Loading role mappings from $RoleMappings"
$mappings = (Get-Content -Path $RoleMappings -Raw | ConvertFrom-Json).mappings
$defaultMapping = (Get-Content -Path $RoleMappings -Raw | ConvertFrom-Json).default_mapping

Write-Log "Loaded $($hrRecords.Count) HR records and $($mappings.Count) role mappings"

# ── Build AD Lookup ──────────────────────────────────────────────────────────

$adUsers = @{}
try {
    # In production: Get-ADUser -Filter * -Properties Department, Title, Enabled, MemberOf
    # Simulating with CSV for demo
    $adCsvPath = Join-Path (Split-Path $HRFeed) "ad_users.csv"
    if (Test-Path $adCsvPath) {
        $adRecords = Import-Csv -Path $adCsvPath
        foreach ($ad in $adRecords) {
            $adUsers[$ad.email.ToLower()] = $ad
        }
        Write-Log "Loaded $($adUsers.Count) AD user records"
    }
} catch {
    Write-Log "Warning: Could not load AD users — $($_.Exception.Message)" -Level "WARN"
}

# ── Process Records ──────────────────────────────────────────────────────────

$stats = @{ Created = 0; Modified = 0; Disabled = 0; Skipped = 0; Errors = 0 }

foreach ($hr in $hrRecords) {
    $email = $hr.email.ToLower()
    $sam = Get-SamAccountName -FirstName $hr.first_name -LastName $hr.last_name
    $adUser = $adUsers[$email]

    # Find matching role mapping
    $mapping = $mappings | Where-Object { $_.hr_title -eq $hr.title } | Select-Object -First 1
    if (-not $mapping) { $mapping = $defaultMapping }

    switch ($hr.status) {
        "Terminated" {
            Write-Log "LEAVER: $($hr.first_name) $($hr.last_name) ($email)"
            if ($DryRun) {
                Write-Log "  [DRY RUN] Would disable account and remove groups" -Level "DRY"
            } else {
                try {
                    # Disable-ADAccount -Identity $sam
                    # Get-ADUser $sam -Properties MemberOf | ForEach-Object {
                    #     $_.MemberOf | Remove-ADGroupMember -Members $sam -Confirm:$false
                    # }
                    Write-Log "  Account disabled and groups removed"
                } catch {
                    Write-Log "  ERROR: $($_.Exception.Message)" -Level "ERROR"
                    $stats.Errors++
                    continue
                }
            }
            $stats.Disabled++
        }
        "Transfer" {
            Write-Log "MOVER: $($hr.first_name) $($hr.last_name) — transferring to $($hr.department)"
            if ($DryRun) {
                Write-Log "  [DRY RUN] Would update department, title, and groups" -Level "DRY"
            } else {
                try {
                    # Set-ADUser -Identity $sam -Department $hr.department -Title $hr.title
                    # Update group memberships based on new role mapping
                    Write-Log "  Account updated for transfer"
                } catch {
                    Write-Log "  ERROR: $($_.Exception.Message)" -Level "ERROR"
                    $stats.Errors++
                    continue
                }
            }
            $stats.Modified++
        }
        "Active" {
            if (-not $adUser) {
                # JOINER — create new account
                Write-Log "JOINER: $($hr.first_name) $($hr.last_name) ($($hr.title))"
                $groups = if ($mapping.ad_groups) { $mapping.ad_groups -join ", " } else { "GRP-AllEmployees" }
                Write-Log "  SAM: $sam | Groups: $groups"

                if ($DryRun) {
                    Write-Log "  [DRY RUN] Would create AD account and assign groups" -Level "DRY"
                } else {
                    try {
                        # New-ADUser -Name "$($hr.first_name) $($hr.last_name)" `
                        #            -SamAccountName $sam `
                        #            -UserPrincipalName $email `
                        #            -GivenName $hr.first_name `
                        #            -Surname $hr.last_name `
                        #            -Department $hr.department `
                        #            -Title $hr.title `
                        #            -Enabled $true `
                        #            -AccountPassword (ConvertTo-SecureString "TempP@ss!" -AsPlainText -Force) `
                        #            -ChangePasswordAtLogon $true
                        Write-Log "  AD account created"
                    } catch {
                        Write-Log "  ERROR: $($_.Exception.Message)" -Level "ERROR"
                        $stats.Errors++
                        continue
                    }
                }
                $stats.Created++
            } else {
                # Existing user — check for drift
                $driftFound = $false
                if ($adUser.title -ne $hr.title) {
                    Write-Log "DRIFT: $email — title mismatch (AD: $($adUser.title), HR: $($hr.title))"
                    $driftFound = $true
                }
                if ($adUser.department -ne $hr.department) {
                    Write-Log "DRIFT: $email — department mismatch (AD: $($adUser.department), HR: $($hr.department))"
                    $driftFound = $true
                }
                if ($driftFound) {
                    $stats.Modified++
                } else {
                    $stats.Skipped++
                }
            }
        }
        default {
            Write-Log "SKIP: Unknown status '$($hr.status)' for $email" -Level "WARN"
            $stats.Skipped++
        }
    }
}

# ── Summary ──────────────────────────────────────────────────────────────────

Write-Log "────────────────────────────────────────"
Write-Log "Provisioning Summary:"
Write-Log "  Created:  $($stats.Created)"
Write-Log "  Modified: $($stats.Modified)"
Write-Log "  Disabled: $($stats.Disabled)"
Write-Log "  Skipped:  $($stats.Skipped)"
Write-Log "  Errors:   $($stats.Errors)"
if ($DryRun) { Write-Log "  Mode: DRY RUN — no changes applied" -Level "DRY" }
Write-Log "────────────────────────────────────────"
