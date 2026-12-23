# AD Detection Rules

Sigma rules for common Active Directory attacks. Each rule comes with a short explanation, known false positives, known blind spots and a test.

[Sigma](https://sigmahq.io) is a vendor-neutral format for detection rules. You write a rule once and convert it for Splunk, Elastic and other tools.

> [!NOTE]
> Every rule is tested on public event logs from labs ([results](#tests)). Eight rules were tested on recordings of the attack itself. For three dMSA rules, an administrator made the same changes by hand. None has run on a production network yet, so all are marked `experimental`.

## Rules

Windows domains use two logon protocols. Kerberos, the default, gives out tickets that prove who an account is. NTLM is the older one.

| Attack | [MITRE ATT&CK](https://attack.mitre.org) ID | Rule | Alerts when | Level |
|---|---|---|---|---|
| [Kerberoasting](docs/kerberoasting.md) | T1558.003 | [RC4 ticket](rules/kerberoasting_rc4.yml) | Someone gets a ticket with weak RC4 encryption for a service that runs under a user account | Medium |
| [Kerberoasting](docs/kerberoasting.md) | T1558.003 | [Many services](rules/kerberoasting_many_services.yml) | One account requests tickets for 5 services in 5 minutes | High |
| [AS-REP roasting](docs/asrep-roasting.md) | T1558.004 | [No preauthentication](rules/asrep_roasting.yml) | A domain controller issues a ticket without checking the password first | High |
| [Password spraying](docs/password-spraying.md) | T1110.003 | [Kerberos](rules/password_spraying_kerberos.yml) | One address fails logons for 10 accounts in 10 minutes | High |
| [Password spraying](docs/password-spraying.md) | T1110.003 | [NTLM](rules/password_spraying_ntlm.yml) | One workstation fails logons for 10 accounts in 10 minutes | High |
| [AD CS relay](docs/adcs-relay.md) | T1649 | [Certificate logon](rules/adcs_relay_certificate_logon.yml) | A computer account gets a ticket with a certificate instead of its password | Medium |
| [AD CS relay](docs/adcs-relay.md) | T1557.001, T1649 | [NTLM and certificate](rules/adcs_relay_ntlm_and_certificate.yml) | The same computer account also used NTLM within 15 minutes | High |
| [dMSA abuse](docs/dmsa-abuse.md) | T1136.002 | [Created](rules/dmsa_created.yml) | Someone creates a delegated managed service account (dMSA) | Medium |
| [dMSA abuse](docs/dmsa-abuse.md) | T1098 | [Linked to an account](rules/dmsa_linked_to_account.yml) | A dMSA is linked to another account | Medium |
| [dMSA abuse](docs/dmsa-abuse.md) | T1098 | [State written](rules/dmsa_state_written.yml) | Someone marks a dMSA as migrated | High |
| [dMSA abuse](docs/dmsa-abuse.md) | T1098 | [Logon as domain admin](rules/dmsa_admin_logon.yml) | A computer or managed service account logs on with a domain admin group | High |

The guides use the field names from the **Details** tab of Event Viewer. The **General** tab uses other labels, for example "Account Name" for `TargetUserName`.

## Log requirements

On every domain controller, open PowerShell as administrator and turn on:

```powershell
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
```

```powershell
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable
```

```powershell
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
```

The dMSA rules need more, see [their log requirements](docs/dmsa-abuse.md#log-requirements).

These commands set the local policy, which a domain GPO can override. In production, use a GPO instead. The settings are under Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration.

> [!CAUTION]
> Put every audit setting you still need in that GPO, or in another GPO that applies to the domain controllers. Windows clears the existing audit settings before it applies the ones from GPOs, including settings that are on by default, such as `Logon`.

Send the Security log from all domain controllers to one place; an attacker's requests can land on any of them.

## Use a rule

Download this repository and open a terminal in its folder. Create a virtual environment as shown under [Tests](#tests). Then install the converter and the plugin for your tool. This example uses Splunk:

```bash
pip install sigma-cli
```

```bash
sigma plugin install splunk
```

```bash
sigma convert -t splunk --without-pipeline rules/kerberoasting_rc4.yml
```

`--without-pipeline` keeps the Windows field names as they are. That fits Splunk if it collects the Security log as XML. The older text format uses other names, such as `Ticket_Encryption_Type`, so change those in the query by hand. Do not use `-p splunk_windows` for XML events: it searches only the text format, so it finds nothing and shows no error.

For Elastic, replace `--without-pipeline` with `-p ecs_windows`.

Test the query on your own data before you turn on alerts. To leave out a known exception, add a filter above the rule's `condition` line. This example for the RC4 rule accepts tickets for one old service, but only when its usual server asks for them:

```yaml
    filter_main_known:
        ServiceName: 'svc_old_app'
        IpAddress: '::ffff:10.0.0.5'
```

Copy the values exactly as your own events show them. For Elastic, write the address line as `IpAddress|cidr: '10.0.0.5/32'`, because Elastic stores addresses in their own type and without `::ffff:`.

The condition must end with `and not 1 of filter_main_*`, so add that if it is missing. Without it, the converter ignores the filter and shows no error.

### Which tools work

Four rules count or combine events: Many services, both password spraying rules, and NTLM and certificate. Not every converter can handle those. Checked on 2026-12-23 by converting every rule:

| Tool | Name in `sigma-cli` | Rules that match one event | Rules that count or combine events |
|---|---|---|---|
| Splunk | `splunk` | Works | Works |
| Elastic | `esql`, from the plugin `elasticsearch` | Works | Works |
| Grafana Loki | `loki` | Works | Works |
| Microsoft Sentinel | `kusto` | Needs work by hand | Not supported |

The Sentinel converter does not work with the newest `sigma-cli`. Install it in its own virtual environment, and pip picks matching versions:

```bash
pip install sigma-cli pysigma-backend-kusto==1.0.1
```

Its output is only a condition. Put `SecurityEvent | where` in front of it. That table has no column for some fields, such as `TicketEncryptionType` and `PreAuthType`; read those from its `EventData` column first.

## Tests

Both tests convert each rule to SQL and run it on a list of events. You need Python 3.11 or newer. Kali, Debian and Ubuntu refuse `pip install` outside a virtual environment, so create one first:

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```

On Windows, use Command Prompt, type `python` instead of `python3`, and run `.venv\Scripts\activate` as the second command.

**Made-up events.** Small cases that check every condition of a rule and some of its known blind spots. Every rule needs at least one case that alerts and one that does not.

```bash
python3 tests/test_rules.py
```

**Recorded attacks.** Public event logs from other people's labs. The first run downloads 33 MB. [recordings.yml](tests/recordings.yml) lists every source.

```bash
python3 tests/test_recorded.py
```

| Recording | Result |
|---|---|
| Kerberoasting, 3 recordings | RC4 ticket detected all 3. Many services detected the 1 with 30 services; the other 2 asked for one service each |
| AS-REP roasting, 2 recordings | Detected in both |
| Kerberos spraying, 4 recordings | Detected in 3. Missed 1, where only 9 accounts failed and the limit is 10 |
| NTLM spraying, 2 recordings | Detected in both |
| AD CS relay of a domain controller, 1 recording | Detected by both rules |
| dMSA abuse: 1 logon after a real attack, and 1 set of the same directory changes made by an administrator | Detected in both |
| A planned dMSA migration with Microsoft's own commands | Medium alerts only. The recording does not show the last write, state 2 on the dMSA, so a real migration may trigger State written too |
| 54 wrong passwords for one user | No alert, as intended: one account is not spraying |
| BloodHound, a tool that maps Active Directory, asking for tickets to 16 computers | No alert, as intended: computer passwords are too long to guess |

None of these recordings shows a busy network at work, so how often the rules alert on normal activity is untested. All Kerberoasting recordings use RC4, so AES requests are tested only with made-up events.

## Planned

- AD CS relay, seen from the certificate server (events 4886 and 4887)
- Pass-the-Hash (T1550.002)
- DCSync (T1003.006)

The [Active Directory Security Assessment Lab](https://github.com/jyothendra-offsec/active-directory-security-assessment) can produce your own logs for Kerberoasting and password spraying. Test only on systems you own or have written permission to test.
