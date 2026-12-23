# AS-REP roasting (T1558.004)

## The attack

Kerberos normally makes a user prove they know their password before it sends anything back. This step is called preauthentication. If an account has **Do not require Kerberos preauthentication** set, a domain controller answers anyone who asks. Part of the reply is encrypted with a key made from the account's password, and the attacker guesses it offline.

The attacker needs only network access to a domain controller and the account name, not a domain account.

## What the logs show

Each request creates event **4768** on the domain controller that answered it.

| Field | Meaning |
|---|---|
| `TargetUserName` | The account the ticket is for, which is the possible victim |
| `PreAuthType` | `0` means no preauthentication; `2` is a normal password logon |
| `TicketEncryptionType` | `0x17` is RC4; `0x11` and `0x12` are AES |
| `IpAddress` | Where the request came from |
| `Status` | `0x0` means the ticket was issued |

## The rule

**[No preauthentication](../rules/asrep_roasting.yml)** alerts on any ticket issued with `PreAuthType` 0. It does not check for RC4, because an attacker can ask for AES as well.

Few accounts should have this setting, so the rule should stay quiet once they are fixed.

## False positives

The account's own normal logons create the same event. If an account must keep the setting, exclude it only together with its known addresses. Excluding the account everywhere hides the attack.

## Blind spots

- The rule cannot tell a normal logon by an affected account from an attack. The source address is the main clue.
- An attacker who can change accounts may turn the setting on, roast the account and turn it off again. Watch event 4738 for that change.

## When it alerts

1. Does the address belong to a machine this account normally uses?
2. Did the same address request tickets for other accounts? That suggests someone is working through a list.
3. Check when the setting was turned on and by whom.
4. If you cannot explain the request, reset the account's password and investigate the source machine.

## Fix

List the affected accounts, then turn preauthentication back on:

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth
```

```powershell
Set-ADAccountControl -Identity <account> -DoesNotRequirePreAuth $false
```

Reset the password afterward, because someone may already have captured a reply.
