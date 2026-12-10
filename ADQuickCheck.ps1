#Requires -Version 5.1
<#
.SYNOPSIS
    AD QuickCheck - 8 read-only Active Directory hygiene checks in under a minute.

.DESCRIPTION
    Runs eight quick, read-only checks against the current domain and prints
    a colour-coded summary. Nothing is changed, nothing is exported, nothing
    leaves your machine.

    This is a free taster. It does not replace a real audit.

.PARAMETER StaleDays
    A privileged account with no logon for this many days is flagged. Default 90.

.PARAMETER KrbtgtMaxAgeDays
    Maximum acceptable age of the krbtgt password. Default 180.

.PARAMETER ShowNames
    Print the first 10 account names behind each finding (screen only).

.EXAMPLE
    .\ADQuickCheck.ps1
    .\ADQuickCheck.ps1 -ShowNames

.NOTES
    Requires the ActiveDirectory PowerShell module (RSAT) and a normal
    domain user account. Read-only: only Get-AD* cmdlets are used.
    (c) Cloud AlBarshah Technologies - see LICENSE. cloud-abt.ae
#>
[CmdletBinding()]
param(
    [int]$StaleDays = 90,
    [int]$KrbtgtMaxAgeDays = 180,
    [switch]$ShowNames
)

$ErrorActionPreference = 'Stop'

try {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain
} catch {
    Write-Error "ActiveDirectory module or domain not reachable: $($_.Exception.Message)"
    return
}

$results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param([string]$Check, [string]$Status, [string]$Detail, [object[]]$Names = @())
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail; Names = $Names }) | Out-Null
}

# 1. Stale accounts in Domain Admins / Administrators
try {
    $cutoff = (Get-Date).AddDays(-$StaleDays)
    $groups = @("$($domain.DomainSID)-512", 'S-1-5-32-544')
    $privUsers = foreach ($g in $groups) {
        Get-ADGroupMember -Identity $g -Recursive | Where-Object objectClass -eq 'user' |
            Get-ADUser -Properties LastLogonDate, Enabled
    }
    $stale = $privUsers | Sort-Object SamAccountName -Unique |
        Where-Object { $_.Enabled -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff) }
    $status = if ($stale.Count -eq 0) { 'OK' } else { 'CRIT' }
    Add-Result "Privileged accounts idle > $StaleDays days" $status "$($stale.Count) enabled account(s)" ($stale.SamAccountName)
} catch { Add-Result 'Privileged accounts idle' 'N/A' $_.Exception.Message }

# 2. krbtgt password age
try {
    $k = Get-ADUser krbtgt -Properties PasswordLastSet
    $age = [int]((Get-Date) - $k.PasswordLastSet).TotalDays
    $status = if ($age -le $KrbtgtMaxAgeDays) { 'OK' } else { 'CRIT' }
    Add-Result 'krbtgt password age' $status "$age days (last set $($k.PasswordLastSet.ToString('yyyy-MM-dd')))"
} catch { Add-Result 'krbtgt password age' 'N/A' $_.Exception.Message }

# 3. MachineAccountQuota
try {
    $maq = (Get-ADObject -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
    $status = if ($maq -eq 0) { 'OK' } else { 'WARN' }
    Add-Result 'MachineAccountQuota' $status "value = $maq (0 recommended)"
} catch { Add-Result 'MachineAccountQuota' 'N/A' $_.Exception.Message }

# 4. Privileged accounts (adminCount=1) with a password that never expires
try {
    $pne = Get-ADUser -Filter 'adminCount -eq 1 -and Enabled -eq $true -and PasswordNeverExpires -eq $true'
    $status = if (@($pne).Count -eq 0) { 'OK' } else { 'CRIT' }
    Add-Result 'Admin accounts, password never expires' $status "$(@($pne).Count) account(s)" ($pne.SamAccountName)
} catch { Add-Result 'Admin accounts, password never expires' 'N/A' $_.Exception.Message }

# 5. Kerberoastable user accounts (SPN set)
try {
    $spn = Get-ADUser -Filter 'ServicePrincipalName -like "*" -and Enabled -eq $true' -Properties adminCount, PasswordLastSet |
        Where-Object SamAccountName -ne 'krbtgt'
    $adm = @($spn | Where-Object adminCount -eq 1)
    $oldest = if ($spn) { [int]((Get-Date) - ($spn | Sort-Object PasswordLastSet | Select-Object -First 1).PasswordLastSet).TotalDays } else { 0 }
    $status = if (@($spn).Count -eq 0) { 'OK' } elseif ($adm.Count -gt 0) { 'CRIT' } else { 'WARN' }
    Add-Result 'Kerberoastable accounts (SPN on users)' $status "$(@($spn).Count) account(s), $($adm.Count) privileged, oldest password $oldest days" ($spn.SamAccountName)
} catch { Add-Result 'Kerberoastable accounts' 'N/A' $_.Exception.Message }

# 6. Unconstrained delegation (excluding domain controllers)
try {
    $uc = @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties PrimaryGroupID | Where-Object PrimaryGroupID -ne 516)
    $uu = @(Get-ADUser -Filter 'TrustedForDelegation -eq $true')
    $status = if (($uc.Count + $uu.Count) -eq 0) { 'OK' } else { 'CRIT' }
    Add-Result 'Unconstrained delegation (non-DC)' $status "$($uc.Count) computer(s), $($uu.Count) user(s)" ($uc.Name + $uu.SamAccountName)
} catch { Add-Result 'Unconstrained delegation' 'N/A' $_.Exception.Message }

# 7. AS-REP roastable accounts
try {
    $asrep = Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true -and Enabled -eq $true'
    $status = if (@($asrep).Count -eq 0) { 'OK' } else { 'WARN' }
    Add-Result 'Kerberos pre-auth disabled' $status "$(@($asrep).Count) account(s)" ($asrep.SamAccountName)
} catch { Add-Result 'Kerberos pre-auth disabled' 'N/A' $_.Exception.Message }

# 8. Accounts that do not require a password
try {
    $npr = Get-ADUser -Filter 'PasswordNotRequired -eq $true -and Enabled -eq $true'
    $status = if (@($npr).Count -eq 0) { 'OK' } else { 'WARN' }
    Add-Result 'Password not required flag' $status "$(@($npr).Count) account(s)" ($npr.SamAccountName)
} catch { Add-Result 'Password not required flag' 'N/A' $_.Exception.Message }

# --- Output (screen only) ---
$colors = @{ OK = 'Green'; WARN = 'Yellow'; CRIT = 'Red'; 'N/A' = 'DarkGray' }
Write-Host ''
Write-Host "AD QuickCheck  -  $($domain.DNSRoot)  -  $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor Cyan
Write-Host ('-' * 78)
foreach ($r in $results) {
    Write-Host ('[{0,-4}] ' -f $r.Status) -ForegroundColor $colors[$r.Status] -NoNewline
    Write-Host ('{0,-42} {1}' -f $r.Check, $r.Detail)
    if ($ShowNames -and $r.Names) {
        $shown = @($r.Names | Select-Object -First 10)
        Write-Host ('       ' + ($shown -join ', ') + $(if (@($r.Names).Count -gt 10) { ' ...' } else { '' })) -ForegroundColor DarkGray
    }
}
Write-Host ('-' * 78)
$crit = @($results | Where-Object Status -eq 'CRIT').Count
$warn = @($results | Where-Object Status -eq 'WARN').Count
Write-Host "Summary: $crit critical, $warn warning(s), out of $($results.Count) checks." -ForegroundColor White
Write-Host 'This is a quick taster, not an audit. Full assessment: cloud-abt.ae' -ForegroundColor DarkGray
Write-Host ''
