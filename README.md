# AD Detection Rules

Sigma rules for common Active Directory attacks. Each rule comes with a short explanation, known false positives, known blind spots and a test.

[Sigma](https://sigmahq.io) is a vendor-neutral format for detection rules. You write a rule once and convert it for Splunk, Elastic, Microsoft Sentinel and other tools.

> [!NOTE]
> Every rule is tested on public event logs, recorded while the attack ran in a lab ([results](#tests)). None has run on a production network yet, so all are marked `experimental`.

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

Not every converter can handle rules that count events, such as the spraying rules. Checked on 2026-12-23 by converting every rule:

| Tool | Rules that match one event | Rules that count events |
|---|---|---|
| Splunk (`splunk`) | Works | Works |
| Elastic (`esql`) | Works | Works |
| Grafana Loki (`loki`) | Works | Works |
| Microsoft Sentinel (`kusto`) | Works, see below | Not supported |

The Sentinel converter does not work with the newest `sigma-cli` yet. Install it in its own virtual environment, and pip picks matching versions:

```bash
pip install sigma-cli pysigma-backend-kusto==1.0.1
```

## Tests

Both tests convert each rule to SQL and run it on a list of events. You need Python 3.11 or newer. Work in a virtual environment; Kali, Debian and Ubuntu refuse `pip install` outside one.

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```

**Made-up events.** Small cases that check each part of a rule, including its known blind spots. Every rule needs at least one case that alerts and one that does not.

```bash
python3 tests/test_rules.py
```

**Recorded attacks.** Public event logs from other people's labs. The first run downloads 33 MB. [recordings.yml](tests/recordings.yml) lists every source.

```bash
python3 tests/test_recorded.py
```

| Recording | Result |
|---|---|
| Kerberoasting, 3 recordings | Detected in all 3 |
| AS-REP roasting, 2 recordings | Detected in both |
| Kerberos spraying and user enumeration, 4 recordings | Detected in 3. Missed 1, where only 9 accounts failed and the limit is 10 |
| NTLM spraying, 2 recordings | Detected in both |
| 54 wrong passwords for one user | No alert, as intended |
| BloodHound asking for tickets to 16 computers | No alert, as intended |
| A small domain over 32 hours, 62,031 events | No alert |

## Planned

- AD CS relay (T1557.001)
- dMSA abuse

To produce real logs for these rules, use the [Active Directory Security Assessment Lab](https://github.com/jyothendra-offsec/active-directory-security-assessment). Test only on systems you own or have written permission to test.
