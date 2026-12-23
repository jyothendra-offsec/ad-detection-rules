# AD Detection Rules

Sigma rules for common Active Directory attacks. Each rule comes with a short explanation, known false positives, known blind spots and a test.

[Sigma](https://sigmahq.io) is a vendor-neutral format for detection rules. You write a rule once and convert it for Splunk, Elastic, Microsoft Sentinel and other tools.

> [!NOTE]
> The rules are tested against made-up events, not yet against logs from a real attack. They are marked `experimental` until that happens.

## Rules

| Attack | ATT&CK | Rule | Alerts when | Level |
|---|---|---|---|---|
| [Kerberoasting](docs/kerberoasting.md) | T1558.003 | [RC4 ticket](rules/kerberoasting_rc4.yml) | A user-run service gets an RC4 ticket | Medium |
| [Kerberoasting](docs/kerberoasting.md) | T1558.003 | [Many services](rules/kerberoasting_many_services.yml) | One account requests tickets for 5 services in 5 minutes | High |
| [AS-REP roasting](docs/asrep-roasting.md) | T1558.004 | [No preauthentication](rules/asrep_roasting.yml) | A ticket is issued without preauthentication | High |
| [Password spraying](docs/password-spraying.md) | T1110.003 | [Kerberos](rules/password_spraying_kerberos.yml) | One address fails logons for 10 accounts in 10 minutes | High |
| [Password spraying](docs/password-spraying.md) | T1110.003 | [NTLM](rules/password_spraying_ntlm.yml) | One workstation fails logons for 10 accounts in 10 minutes | High |

## Log requirements

On every domain controller, turn on:

```powershell
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
```

```powershell
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable
```

```powershell
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
```

These set the local policy, which a domain GPO can override. In production, set them in a GPO. Send the Security log from all domain controllers to one place; an attacker's requests can land on any of them.

## Use a rule

Install the converter and the plugin for your tool. This example uses Splunk:

```bash
pip install sigma-cli
```

```bash
sigma plugin install splunk
```

```bash
sigma convert -t splunk --without-pipeline rules/kerberoasting_rc4.yml
```

`--without-pipeline` keeps the Windows field names as they are. If your tool renames them, use its pipeline instead. Test the query on your own data and add your known exceptions before you turn on alerts.

## Run the tests

```bash
pip install -r requirements.txt
```

```bash
python3 tests/test_rules.py
```

The test converts each rule to SQL, runs it on sample events and checks that it alerts only when it should. Every rule needs at least one case that alerts and one that does not.

## Planned

- AD CS relay (T1557.001)
- dMSA abuse

To produce real logs for these rules, use the [Active Directory Security Assessment Lab](https://github.com/jyothendra-offsec/active-directory-security-assessment). Test only on systems you own or have written permission to test.
