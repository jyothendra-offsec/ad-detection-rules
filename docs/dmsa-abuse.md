# dMSA abuse, also called BadSuccessor (T1098)

## The attack

Windows Server 2025 added delegated managed service accounts (dMSAs). A dMSA can replace an old service account and take over its rights. Two attributes on the dMSA control this: a link to the old account, and the state of the migration.

1. The attacker finds a place in the directory where they may create objects, such as one organizational unit (OU). They create a dMSA there.
2. They link the dMSA to a valuable account, for example a domain administrator, and set the state to 2, "completed".
3. They ask for a Kerberos ticket as the dMSA. The ticket has the rights of the linked account.

Microsoft fixed this in August 2025 (CVE-2025-53779). A patched domain controller also wants a link in the other direction, from the old account to the dMSA. An attacker who may change the target account can still write both links and take the account over.

The attack needs at least one Windows Server 2025 domain controller.

## What the logs show

| Event | What happened | Fields to look at |
|---|---|---|
| 5137 | A dMSA was created | `ObjectClass` is `msDS-DelegatedManagedServiceAccount`; `SubjectUserName` created it |
| 5136 | A link or the state was written | `AttributeLDAPDisplayName` is one of the names below; `AttributeValue` is the new value; `OperationType` `%%14674` means a value was added |
| 4627 | The dMSA logged on | `TargetUserName` ends in `$`; `GroupMembership` lists the groups of the linked account |

| Attribute | Meaning |
|---|---|
| `msDS-ManagedAccountPrecededByLink` | Link on the dMSA to the old account |
| `msDS-SupersededManagedAccountLink` | Link on the old account to the dMSA |
| `msDS-DelegatedMSAState` | State of the migration |

## Log requirements

Windows does not log these three events by default. On every domain controller, open PowerShell as administrator and turn on:

```powershell
auditpol /set /subcategory:"Directory Service Changes" /success:enable
```

```powershell
auditpol /set /subcategory:"Group Membership" /success:enable
```

Event 4627 also needs `Logon` auditing. It is on by default on servers, but a GPO that leaves it out turns it off.

Events 5136 and 5137 also need an auditing entry in the directory. In a lab, add one for the whole domain. Run this on a domain controller as a domain administrator:

```powershell
Import-Module ActiveDirectory
$path = 'AD:\' + (Get-ADDomain).DistinguishedName
$acl = Get-Acl -Path $path -Audit
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    [System.Security.Principal.SecurityIdentifier]'S-1-1-0',
    [System.DirectoryServices.ActiveDirectoryRights]'CreateChild,WriteProperty',
    [System.Security.AccessControl.AuditFlags]::Success,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)
$acl.AddAuditRule($rule)
Set-Acl -Path $path -AclObject $acl
```

This logs every new object and every changed attribute in the domain, which is too much for a busy network. There, use narrower entries on the domain instead:

- For events 5136: the entries that Microsoft lists under [Configure domain object auditing](https://learn.microsoft.com/en-us/defender-for-identity/configure-windows-event-collection). You do not need Defender for Identity for this.
- For event 5137: one more entry for Everyone, type Success, that applies to **This object and all descendant objects** and has only the permission **Create msDS-DelegatedManagedServiceAccount objects**.

## The rules

**[Logon as domain admin](../rules/dmsa_admin_logon.yml)** alerts when a computer or managed service account logs on with the Domain Admins, Schema Admins or Enterprise Admins group. An alert usually means the attack has already worked. The rule needs the `Group Membership` setting above but no auditing entry in the directory, so it is the easiest rule to start with.

**[State written](../rules/dmsa_state_written.yml)** alerts when the state is set to 2, as the public attack tools do. Microsoft's `Complete-ADServiceAccountMigration` command also ends with state 2. The recorded migration does not show that write, but the recording may have stopped too early. Expect a planned migration to trigger this rule too.

**[Linked to an account](../rules/dmsa_linked_to_account.yml)** alerts when either link is written. `AttributeValue` shows the other account. Microsoft's migration commands write the same links.

**[Created](../rules/dmsa_created.yml)** alerts on every new dMSA. If you do not use dMSAs, raise its level to high.

## False positives

- A planned migration by a domain administrator triggers the last two rules, and probably "State written" too. If anyone else wrote the link, treat it as an attack until they have explained it. Microsoft also lets administrators with equivalent rights migrate accounts.
- A dMSA that replaced an administrator's service account in a planned migration triggers "Logon as domain admin". So does a computer or managed service account that really is in Domain Admins. Neither should have those rights.
- An administrator who sets the state to 2 by hand triggers "State written". Microsoft tells administrators to set state 3 for a new dMSA that replaces nothing, and the rule ignores that.

## Blind spots

- Without the auditing entries, the three directory rules see nothing. Event 4741 still shows a new account ending in `$`, but not that it is a dMSA.
- Many attack tools write the link and the state in the same request that creates the dMSA. The recording shows that Windows logs the state of a new dMSA, so the state rule should still work. Whether it logs the link then is not tested, so do not rely on the link rule alone.
- An attacker who takes over a dMSA that has already replaced an account does not need to write any of this. Only the logon rule could alert then, and only if the replaced account was in one of its three groups. It would also alert on the dMSA's normal logons, so the takeover does not stand out.
- The recorded attack is from before the August 2025 fix. The rules have not been tested on an attack against a patched domain controller.
- Event 4627 is written on the computer that was logged on to. If only the domain controllers log it, a logon to another server is missed.
- The logon rule misses links to accounts outside the three groups, such as a backup account. It finds the groups by the end of their ID in `GroupMembership`: `-512}` is Domain Admins, `-518}` Schema Admins and `-519}` Enterprise Admins. Some tools show names instead. If yours does, search for the names.
- The attacker can also request the linked account's password hashes without logging on anywhere. Only the directory rules can catch that.
- Only the domain controller that made a change logs it. Collect logs from all of them, not only from those that run Windows Server 2025.

## When it alerts

1. Who made the change, and was a migration planned? `SubjectUserName` shows it in events 5136 and 5137. After a logon alert, look up event 4741 for the same account name; its `SubjectUserName` created the dMSA.
2. Which account is linked? This command shows it:

   ```powershell
   Get-ADServiceAccount <name> -Properties msDS-ManagedAccountPrecededByLink
   ```

   If the dMSA or its link is already gone, look for event 5136 with one of the two link attributes. For `msDS-ManagedAccountPrecededByLink`, `AttributeValue` shows the linked account. For `msDS-SupersededManagedAccountLink`, `ObjectDN` shows it.

3. If the linked account is a domain administrator, assume the domain is compromised and start your recovery plan.
4. Look for logons by the dMSA in events 4624 and 4627.
5. If the change was not planned, note the current values as evidence. Disable the account that made the change, or the attacker can undo the next steps. Then disable the dMSA and clear both link attributes. On the linked account, also clear `msDS-SupersededServiceAccountState` if it is set. Reset the linked account's password last. If it is a computer, reset it as in step 6 of [AD CS relay](adcs-relay.md#when-it-alerts).
6. Find out why the person could create objects there, and remove that right.

## Fix

- Install the August 2025 update or a later one on every Windows Server 2025 domain controller.
- Find out who can create dMSAs. Akamai's [Get-BadSuccessorOUPermissions.ps1](https://github.com/akamai/BadSuccessor) lists them for OUs only, so also check containers such as `CN=Computers`. [dmsa-delegation](https://github.com/jyothendra-offsec/dmsa-delegation) reviews an exported permission list.
- Compare your dMSAs over time with [dmsa-change-review](https://github.com/jyothendra-offsec/dmsa-change-review).
