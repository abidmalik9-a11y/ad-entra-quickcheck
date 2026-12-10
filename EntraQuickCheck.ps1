#Requires -Version 5.1
<#
.SYNOPSIS
    Entra QuickCheck - 8 read-only Microsoft Entra ID hygiene checks.

.DESCRIPTION
    Uses Microsoft Graph (read-only scopes) to run eight quick checks on your
    tenant and prints a colour-coded summary. Nothing is changed, nothing is
    exported, nothing leaves your machine except the Graph queries themselves.

    This is a free taster. It does not replace a real assessment.

.PARAMETER ShowNames
    Print the first 10 objects behind each finding (screen only).

.EXAMPLE
    .\EntraQuickCheck.ps1
    .\EntraQuickCheck.ps1 -ShowNames

.NOTES
    Requires the Microsoft.Graph.Authentication module:
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Sign in with a Global Reader (or Security Reader) account. You will be asked
    to consent to read-only permissions. Some checks need Entra ID P1 and are
    reported as N/A when the licence is missing.
    (c) Cloud AlBarshah Technologies - see LICENSE. cloud-abt.ae
#>
[CmdletBinding()]
param([switch]$ShowNames)

$ErrorActionPreference = 'Stop'
$scopes = 'Directory.Read.All', 'Policy.Read.All', 'Application.Read.All', 'AuditLog.Read.All'

try {
    Import-Module Microsoft.Graph.Authentication
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
    $ctx = Get-MgContext
} catch {
    Write-Error "Cannot connect to Microsoft Graph: $($_.Exception.Message)"
    return
}

$results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param([string]$Check, [string]$Status, [string]$Detail, [object[]]$Names = @())
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail; Names = $Names }) | Out-Null
}

function Get-GraphAll {
    param([string]$Uri)
    $items = New-Object System.Collections.Generic.List[object]
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri
        foreach ($v in $page.value) { $items.Add($v) | Out-Null }
        $Uri = $page.'@odata.nextLink'
    }
    return $items
}

# Privileged roles to inspect: Global Admin, Privileged Role Admin, Security Admin, Exchange Admin
$roleTemplates = @{
    'Global Administrator'          = '62e90394-69f5-4237-9190-012177145e10'
    'Privileged Role Administrator' = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
    'Security Administrator'        = '194ae4cb-b126-40b2-bd5b-6091b380977d'
    'Exchange Administrator'        = '29232cdf-9323-42fd-ade2-1d097af3e4de'
}
$privUsers = @{}
$gaCount = $null
$rolesErr = $null
try {
    foreach ($name in $roleTemplates.Keys) {
        $tpl = $roleTemplates[$name]
        $role = Get-GraphAll "https://graph.microsoft.com/v1.0/directoryRoles?`$filter=roleTemplateId eq '$tpl'"
        if (-not $role) { if ($name -eq 'Global Administrator') { $gaCount = 0 }; continue }
        $members = Get-GraphAll "https://graph.microsoft.com/v1.0/directoryRoles/$($role[0].id)/members?`$select=id,displayName,userPrincipalName,onPremisesSyncEnabled"
        $users = @($members | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.user' })
        if ($name -eq 'Global Administrator') { $gaCount = $users.Count }
        foreach ($u in $users) { $privUsers[$u.id] = $u }
    }
} catch { $rolesErr = $_.Exception.Message }

# 1. Number of Global Administrators
if ($null -ne $gaCount) {
    $status = if ($gaCount -ge 2 -and $gaCount -le 5) { 'OK' } else { 'WARN' }
    Add-Result 'Global Administrators (users)' $status "$gaCount (2 to 5 recommended)"
} else { Add-Result 'Global Administrators (users)' 'N/A' $rolesErr }

# 2. Synced on-premises accounts holding privileged roles
if (-not $rolesErr) {
    $synced = @($privUsers.Values | Where-Object { $_.onPremisesSyncEnabled -eq $true })
    $status = if ($synced.Count -eq 0) { 'OK' } else { 'CRIT' }
    Add-Result 'Synced AD accounts with Entra admin roles' $status "$($synced.Count) account(s)" ($synced.userPrincipalName)
} else { Add-Result 'Synced AD accounts with Entra admin roles' 'N/A' $rolesErr }

# 3. Admins without MFA registration (needs Entra ID P1)
try {
    $reg = Get-GraphAll "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?`$filter=isAdmin eq true"
    $noMfa = @($reg | Where-Object { $_.isMfaRegistered -eq $false })
    $status = if ($noMfa.Count -eq 0) { 'OK' } else { 'CRIT' }
    Add-Result 'Admins with no MFA registered' $status "$($noMfa.Count) of $(@($reg).Count) admin(s)" ($noMfa.userPrincipalName)
} catch { Add-Result 'Admins with no MFA registered' 'N/A' 'needs Entra ID P1 and AuditLog.Read.All' }

# 4. Legacy authentication blocked (Conditional Access or Security Defaults)
try {
    $sd = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
    $ca = @()
    try { $ca = @(Get-GraphAll 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies') } catch { }
    $legacyBlock = @($ca | Where-Object {
        $_.state -eq 'enabled' -and
        (($_.conditions.clientAppTypes -contains 'exchangeActiveSync') -or ($_.conditions.clientAppTypes -contains 'other')) -and
        ($_.grantControls.builtInControls -contains 'block')
    })
    if ($legacyBlock.Count -gt 0) { Add-Result 'Legacy authentication blocked' 'OK' "Conditional Access: $($legacyBlock.Count) blocking policy" }
    elseif ($sd.isEnabled) { Add-Result 'Legacy authentication blocked' 'OK' 'Security Defaults enabled' }
    else { Add-Result 'Legacy authentication blocked' 'CRIT' 'no blocking policy and Security Defaults off' }

    # 5. Conditional Access hygiene
    if ($ca.Count -gt 0 -or -not $sd.isEnabled) {
        $enabled = @($ca | Where-Object state -eq 'enabled').Count
        $report  = @($ca | Where-Object state -eq 'enabledForReportingButNotEnforced').Count
        $off     = @($ca | Where-Object state -eq 'disabled').Count
        $status = if ($enabled -eq 0 -and -not $sd.isEnabled) { 'CRIT' } elseif ($report + $off -gt $enabled) { 'WARN' } else { 'OK' }
        Add-Result 'Conditional Access policies' $status "$enabled enabled, $report report-only, $off disabled"
    } else { Add-Result 'Conditional Access policies' 'INFO' 'Security Defaults in use, no custom policies' }
} catch { Add-Result 'Legacy authentication blocked' 'N/A' $_.Exception.Message }

# 6. SMS / voice as authentication methods
try {
    $weak = @()
    foreach ($m in 'Sms', 'Voice') {
        $cfg = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$m"
        if ($cfg.state -eq 'enabled') { $weak += $m }
    }
    $status = if ($weak.Count -eq 0) { 'OK' } else { 'WARN' }
    $detail = if ($weak.Count -eq 0) { 'disabled' } else { "enabled: $($weak -join ', ')" }
    Add-Result 'SMS / voice authentication methods' $status $detail
} catch { Add-Result 'SMS / voice authentication methods' 'N/A' $_.Exception.Message }

# 7. Guest accounts
try {
    $g = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/`$count?`$filter=userType eq 'Guest'" -Headers @{ ConsistencyLevel = 'eventual' }
    Add-Result 'Guest accounts' 'INFO' "$g guest(s), review who still needs access"
} catch { Add-Result 'Guest accounts' 'N/A' $_.Exception.Message }

# 8. App registrations: expired or very long-lived secrets
try {
    $apps = Get-GraphAll 'https://graph.microsoft.com/v1.0/applications?$select=displayName,passwordCredentials&$top=999'
    $now = Get-Date
    $bad = foreach ($a in $apps) {
        foreach ($s in $a.passwordCredentials) {
            $end = [datetime]$s.endDateTime; $start = [datetime]$s.startDateTime
            if ($end -lt $now -or ($end - $start).TotalDays -gt 730) { $a.displayName; break }
        }
    }
    $bad = @($bad)
    $status = if ($bad.Count -eq 0) { 'OK' } else { 'WARN' }
    Add-Result 'App secrets expired or lifetime > 2 years' $status "$($bad.Count) app(s)" $bad
} catch { Add-Result 'App secrets' 'N/A' $_.Exception.Message }

# --- Output (screen only) ---
$colors = @{ OK = 'Green'; WARN = 'Yellow'; CRIT = 'Red'; INFO = 'Cyan'; 'N/A' = 'DarkGray' }
Write-Host ''
Write-Host "Entra QuickCheck  -  tenant $($ctx.TenantId)  -  $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor Cyan
Write-Host ('-' * 78)
foreach ($r in $results) {
    Write-Host ('[{0,-4}] ' -f $r.Status) -ForegroundColor $colors[$r.Status] -NoNewline
    Write-Host ('{0,-44} {1}' -f $r.Check, $r.Detail)
    if ($ShowNames -and $r.Names) {
        $shown = @($r.Names | Select-Object -First 10)
        Write-Host ('       ' + ($shown -join ', ') + $(if (@($r.Names).Count -gt 10) { ' ...' } else { '' })) -ForegroundColor DarkGray
    }
}
Write-Host ('-' * 78)
$crit = @($results | Where-Object Status -eq 'CRIT').Count
$warn = @($results | Where-Object Status -eq 'WARN').Count
Write-Host "Summary: $crit critical, $warn warning(s), out of $($results.Count) checks." -ForegroundColor White
Write-Host 'This is a quick taster, not an assessment. Full review: cloud-abt.ae' -ForegroundColor DarkGray
Write-Host ''
Disconnect-MgGraph | Out-Null
