# AD & Entra QuickCheck

Two free PowerShell scripts: eight read-only checks for on-premises **Active Directory**, eight for **Microsoft Entra ID**. A minute each.

I audit Active Directory for a living (18 years). The same few weaknesses show up almost every time. These scripts check the first sixteen, so you can see where you stand this afternoon.

## Active Directory: `ADQuickCheck.ps1`

| # | Check | Why it matters |
|---|-------|----------------|
| 1 | Privileged accounts idle for 90+ days | Forgotten admin accounts are an open door |
| 2 | `krbtgt` password age | An old krbtgt keeps Golden Tickets alive |
| 3 | `MachineAccountQuota` | Any user can join machines to the domain |
| 4 | Admin accounts with a password that never expires | Old, unrotated, powerful |
| 5 | Kerberoastable accounts (SPN on user accounts) | Offline password cracking, no alert |
| 6 | Unconstrained delegation (non-DC) | A path to Domain Admin |
| 7 | Kerberos pre-authentication disabled | AS-REP roasting |
| 8 | "Password not required" flag | Accounts that can have an empty password |

### Run it

```powershell
# On a domain-joined machine with RSAT (ActiveDirectory module), as a normal domain user
.\ADQuickCheck.ps1
.\ADQuickCheck.ps1 -ShowNames   # list the accounts behind each finding (screen only)
```

If scripts are blocked: `powershell -ExecutionPolicy Bypass -File .\ADQuickCheck.ps1`


## Entra ID: `EntraQuickCheck.ps1`

| # | Check | Why it matters |
|---|-------|----------------|
| 1 | Number of Global Administrators | Too few is fragile, too many is exposure |
| 2 | Synced AD accounts holding Entra admin roles | An on-prem compromise becomes a cloud takeover |
| 3 | Admins with no MFA registered | The most valuable accounts, the weakest door |
| 4 | Legacy authentication blocked | Legacy protocols skip MFA |
| 5 | Conditional Access policies (enabled / report-only / disabled) | Policies that are not enforced protect nothing |
| 6 | SMS and voice authentication methods | Weaker second factors |
| 7 | Guest accounts | Who still has access? |
| 8 | App secrets expired or older than 2 years | Forgotten credentials on app registrations |

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
.\EntraQuickCheck.ps1
.\EntraQuickCheck.ps1 -ShowNames
```

Sign in with a Global Reader or Security Reader account. Read-only Graph permissions only. Checks that need Entra ID P1 show N/A without the licence.

## Safe by design

- Read-only: `Get-AD*` cmdlets and read-only Microsoft Graph scopes. It changes nothing.
- No export, no report file. Results stay on your screen.
- AD: a normal domain user is enough. Entra: a read-only role is enough.

## What this is not

This is a taster. It does not score your environment, map findings to ANSSI, CIS or NESA IAS v2, check ADCS, trusts, GPOs, LAPS, SMB signing, NTLM, PIM, app permissions or Entra Connect, and it produces no management report. A full assessment covers all of that.

Questions or a full review: **cloud-abt.ae**

## License

Free to run, not free to copy. See [LICENSE](LICENSE).
