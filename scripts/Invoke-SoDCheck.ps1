<#
.SYNOPSIS
    Validates user entitlements against segregation of duties (SoD) rules
    to detect toxic role combinations.

.DESCRIPTION
    Loads entitlement data and SoD rules from configuration, then scans
    all user assignments for conflicting role combinations.

.PARAMETER Ruleset
    Path to the IAM configuration JSON containing SoD rules.

.PARAMETER EntitlementsFile
    Path to the entitlements CSV file.

.PARAMETER DryRun
    If set, only reports findings without triggering remediation.

.EXAMPLE
    .\Invoke-SoDCheck.ps1 -Ruleset .\config\iam_config.json
#>

[CmdletBinding()]
param (
    [string]$Ruleset = ".\config\iam_config.json",
    [string]$EntitlementsFile = ".\data\entitlements.csv",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$ts] [$Level] $Message"
}

# ── Load Configuration ───────────────────────────────────────────────────────

Write-Log "Loading SoD rules from $Ruleset"
$config = Get-Content -Path $Ruleset -Raw | ConvertFrom-Json
$sodRules = $config.sod_rules
Write-Log "Loaded $($sodRules.Count) SoD rule(s)"

Write-Log "Loading entitlements from $EntitlementsFile"
$entitlements = Import-Csv -Path $EntitlementsFile
Write-Log "Loaded $($entitlements.Count) entitlement record(s)"

# ── Group Entitlements by User ───────────────────────────────────────────────

$userEntitlements = @{}
foreach ($ent in $entitlements) {
    $email = $ent.email.ToLower()
    if (-not $userEntitlements.ContainsKey($email)) {
        $userEntitlements[$email] = @()
    }
    $userEntitlements[$email] += $ent.entitlement_name
}

Write-Log "Scanning $($userEntitlements.Count) user(s) against SoD rules..."

# ── Check Each User Against Rules ────────────────────────────────────────────

$violations = @()

foreach ($email in $userEntitlements.Keys) {
    $roles = $userEntitlements[$email]

    # Normalize: add versions without GRP- prefix
    $normalizedRoles = @()
    foreach ($role in $roles) {
        $normalizedRoles += $role
        if ($role -like "GRP-*") {
            $normalizedRoles += ($role -replace "^GRP-", "") -replace "-", "_"
        }
    }

    foreach ($rule in $sodRules) {
        $conflicting = $rule.conflicting_roles
        $matchCount = 0
        $matchedRoles = @()
        foreach ($cr in $conflicting) {
            if ($normalizedRoles -contains $cr) {
                $matchCount++
                $matchedRoles += $cr
            }
        }

        if ($matchCount -ge 2) {
            $violation = [PSCustomObject]@{
                RuleId            = $rule.rule_id
                RuleName          = $rule.name
                Severity          = $rule.severity
                Email             = $email
                ConflictingRoles  = ($matchedRoles -join ", ")
                CompensatingCtrl  = $rule.compensating_control
            }
            $violations += $violation

            $sevLabel = switch ($rule.severity) {
                "critical" { "🔴 CRITICAL" }
                "high"     { "🟠 HIGH" }
                "medium"   { "🟡 MEDIUM" }
                "low"      { "🟢 LOW" }
                default    { "❓ UNKNOWN" }
            }
            Write-Log "  $sevLabel — $($rule.rule_id): $email — $($matchedRoles -join ' + ')"
        }
    }
}

# ── Summary ──────────────────────────────────────────────────────────────────

$critical = ($violations | Where-Object { $_.Severity -eq "critical" }).Count
$high     = ($violations | Where-Object { $_.Severity -eq "high" }).Count
$medium   = ($violations | Where-Object { $_.Severity -eq "medium" }).Count
$low      = ($violations | Where-Object { $_.Severity -eq "low" }).Count

Write-Log "────────────────────────────────────────"
Write-Log "SoD Check Summary:"
Write-Log "  Total Violations: $($violations.Count)"
Write-Log "  Critical: $critical  |  High: $high  |  Medium: $medium  |  Low: $low"
Write-Log "  Affected Users:   $(($violations | Select-Object -ExpandProperty Email -Unique).Count)"
if ($DryRun) { Write-Log "  Mode: DRY RUN — no remediation applied" -Level "DRY" }
Write-Log "────────────────────────────────────────"

# ── Output ───────────────────────────────────────────────────────────────────

$violations
