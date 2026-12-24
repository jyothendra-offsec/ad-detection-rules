# Kerberoasting (T1558.003)

## The attack

Any domain user can ask a domain controller for a ticket to any service that has a service principal name (SPN). Part of that ticket is encrypted with a key made from the service account's password. The attacker takes the ticket away and guesses passwords offline, so no failed logons appear.

Computer accounts have long random passwords. The targets are services that run under user accounts, where a person chose the password.

## What the logs show

Each request creates event **4769** on the domain controller that answered it.

| Field | Meaning |
|---|---|
| `TargetUserName` | Who asked, for example `analyst.lab@CORP.LAB.TEST` |
| `ServiceName` | The account that runs the service |
| `TicketEncryptionType` | `0x17` and `0x18` are RC4; `0x11` and `0x12` are AES |
| `IpAddress` | Where the request came from |
| `Status` | `0x0` means the ticket was issued |

Normal use of a service creates the same event. The rules look for what is unusual about it.

## The rules

**[RC4 ticket](../rules/kerberoasting_rc4.yml)** alerts when someone gets an RC4 ticket for a service that runs under a user account. RC4 tickets are much faster to crack than AES ones. Microsoft is [removing RC4 as a default](https://support.microsoft.com/help/5073381) on domain controllers during 2026, so on patched systems an RC4 ticket should become rare.

**[Many services](../rules/kerberoasting_many_services.yml)** alerts when one account, from one address, gets tickets for five or more user-run services within five minutes. It ignores the encryption type, so it also catches AES requests. In one recorded attack, Rubeus requested tickets for 30 services in two seconds. The limit of five is a starting point; compare it with a normal week in your own logs.

## False positives

- Old applications that still need RC4
- Any service account without an AES setting, if the domain controller does not have the 2026 updates yet. RC4 is the default there, so expect many alerts from the first rule
- Vulnerability scanners, inventory tools and monitoring accounts
- An administrator opening many internal applications at once

## Blind spots

- One AES ticket for one carefully chosen service triggers neither rule.
- Slow requests stay under the five-minute limit. The tests include this case.
- Some converters, including Splunk, count in fixed five-minute blocks. A burst that crosses a block edge can be split and missed.
- Requests split across several accounts or addresses are counted separately.
- The second rule ignores requests made by computer accounts. An attacker who runs as Local System uses the computer's account, so AES requests from there trigger neither rule.

A decoy account catches attackers who request tickets for every service they find, even slowly or from several accounts. Create a user with an SPN and a long random password that nothing uses, and alert on any 4769 for it. It does not help when the attacker asks for one chosen service.

## When it alerts

1. Is the requester a person, a scanner or a service? Does the address match their usual machine?
2. Which services were requested? Check the privileges and password age of each account.
3. Look for logons by those service accounts from new addresses after the request.
4. If you cannot explain the request, reset the passwords of the requested accounts and investigate the requester's machine.

## Fix

Use group managed service accounts where the application supports them. Otherwise set a long random password, remove SPNs that are not needed and take away admin rights the service does not use. AES slows guessing down but does not protect a weak password.
