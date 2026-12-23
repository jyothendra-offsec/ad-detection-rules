# Password spraying (T1110.003)

## The attack

The attacker picks one or two likely passwords, such as the season and year, and tries them on many accounts. Each account sees only one or two failures, so none of them locks out.

## What the logs show

The event depends on the protocol the attacker's tool uses. All of these are on the domain controller that handled the logon.

| Event | Protocol | Status to look for | Source field |
|---|---|---|---|
| 4771 | Kerberos | `0x18`: wrong password | `IpAddress` |
| 4768 | Kerberos | `0x6`: the user does not exist | `IpAddress` |
| 4776 | NTLM | `0xc000006a`: wrong password; `0xc0000064`: the user does not exist | `Workstation` |

`TargetUserName` is the account that was tried. One failure means little. Failures for many accounts from one source are the sign.

## The rules

**[Kerberos](../rules/password_spraying_kerberos.yml)** alerts when one address fails logons for ten or more accounts within ten minutes.

**[NTLM](../rules/password_spraying_ntlm.yml)** does the same for one workstation name, because event 4776 does not record an address.

Both count different accounts, not failures, so one person mistyping a password many times does not trigger them. Ten is a starting point: compare it with a normal week in your own logs. In a lab with only a few test accounts, lower `gte` to match, for example to 2.

## False positives

- Mail, web, VPN and terminal servers that log many people on from one address
- Vulnerability scanners

Do not exclude a shared server completely, because attackers spray through them too. Give it a higher limit.

## Blind spots

- Spraying fewer than ten accounts is missed. One of the recorded attacks shows this: nine accounts failed, so the rule stayed silent.
- Slow spraying stays under the ten-minute limit. The tests include this case.
- Spraying from many addresses is counted separately for each one.
- Windows can log one client as both `10.0.0.5` and `::ffff:10.0.0.5`. The rule counts these as two sources. If your tool can, remove the `::ffff:` prefix first.
- The attacker's tool chooses the workstation name in event 4776, so it can be fake, empty or different each time. The tests include a changing name.
- NetExec, a common spraying tool, leaves the workstation name empty. Splunk and some other tools leave out events that have no value in the field they group by. Fill an empty `Workstation` with a fixed word before you count.
- Accounts that are already locked or disabled return other status codes and are not counted.
- Some converters, including Splunk, count in fixed ten-minute blocks. A burst that crosses a block edge can be split and missed.
- Attempts against Microsoft Entra ID or other cloud logons do not appear in these logs.

## When it alerts

1. What is the source? A shared server needs its own logs checked to find the real client. For NTLM the workstation name can be fake. On the domain controllers, set the policy `Network security: Restrict NTLM: Audit NTLM authentication in this domain` to `Enable all`. From then on, event 8004 names the server that the client connected to (`Secure Channel name`), and you can look for the client in that server's log. Event 8004 is not in the Security log. It is under Applications and Services Logs > Microsoft > Windows > NTLM > Operational.
2. Did any account log on successfully from the same source during or after the failures? Look for 4768 or 4776 with status `0x0`. That account's password was probably guessed, unless event 4768 shows `PreAuthType` `0`. Then the account has preauthentication turned off, and no password was checked.
3. Do the account names follow a list, such as alphabetical order? Do any not exist?
4. Reset the password of any account that succeeded, end its sessions and check what it did next. Then block or isolate the source.

## Fix

Block common passwords, for example with Microsoft Entra Password Protection for on-premises AD. It does not check lists of leaked passwords, so that needs another tool. Require multifactor authentication on everything reachable from the internet. Keep a lockout policy, but do not rely on it: spraying is designed to stay under it.
