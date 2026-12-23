# AD CS relay (T1557.001, T1649)

## The attack

Active Directory Certificate Services (AD CS) can offer a web page for requesting certificates, `/certsrv`. Extended Protection is a check that rejects a logon passed on from another connection. If the page accepts NTLM logons without it, an attacker can use someone else's logon there.

1. The attacker makes a computer, usually a domain controller, log on to the attacker's machine. PetitPotam is a well-known way to do this.
2. The attacker relays that logon to the web page and requests a certificate in the computer's name.
3. The attacker uses the certificate to get a Kerberos ticket as that computer. As a domain controller, they can copy every password hash in the domain. This is called DCSync.

## What the logs show

Both events are on the domain controllers, so the rules do not need logs from the certificate server. You will need that server when you investigate an alert.

| Event | What happened | Fields to look at |
|---|---|---|
| 4776 | A domain controller checked the relayed NTLM logon | `TargetUserName` is the computer, for example `DC01$` |
| 4768 | The certificate was used to get a ticket | `PreAuthType` is `16`; `IpAddress` is the machine that used it; `CertIssuerName` is your certificate authority |

In the recorded attack, the certificate was used 17 seconds after the first relayed logon. `Workstation` in event 4776 showed the domain controller's own name, exactly as in a normal logon, so that event alone proves nothing.

## The rules

**[Certificate logon](../rules/adcs_relay_certificate_logon.yml)** alerts when a computer account gets a ticket with a certificate instead of its password. It also catches certificates stolen in other ways. For a domain controller, treat every alert as serious.

**[NTLM and certificate](../rules/adcs_relay_ntlm_and_certificate.yml)** alerts when the same computer account logs on with NTLM and gets a ticket with a certificate within 15 minutes. It is more certain but misses more, so use both rules.

A list of your domain controllers and their addresses makes this stronger: alert whenever a domain controller's account gets a ticket from any other address. SigmaHQ has [a rule for this](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-placeholder/windows/builtin/security/win_security_dc_machine_accoutn_tgt_non_dc_ip.yml) that you fill in with your own list. Enter each address twice, with and without `::ffff:` in front, because Windows can log both forms.

## False positives

- Windows can set up a device key, with a certificate it makes for itself, and log on with it automatically. Microsoft describes these certificates as issued by the computer to itself, with serial number 01.
- Some companies give computers certificates, for example for Wi-Fi (802.1X). Those computers can trigger the first rule.
- Services that run as Local System use the computer's NTLM logon when they connect by IP address. This only matters for the second rule, and only if the computer also uses a certificate.

If ordinary computers cause many alerts, look at `CertIssuerName` and `CertSerialNumber` to see which case it is. A self-made certificate does not prove that a logon is harmless: an attacker who can change a computer account can add their own key to it (Shadow Credentials). Check `IpAddress` too. Leave a computer out of the first rule only, and never leave out a domain controller.

## Blind spots

- Attackers can also relay Kerberos instead of NTLM. That leaves no event 4776, but the first rule still works.
- A certificate used more than 15 minutes later is missed by the second rule. Certificates usually last a year.
- Some converters, including Splunk, compare events in fixed 15-minute blocks. If a block edge falls between the two events, the second rule can miss them.
- A certificate used over LDAPS, the encrypted directory connection, leaves no event 4768, so both rules miss it. Event 4624, a successful logon, may show a domain controller logging on from an address that is not its own. That is not tested here, and the address can be empty.
- Both rules ignore requests that a domain controller sends to itself (`::1` and `127.0.0.1`), so they miss a certificate used on the domain controller itself.
- Relayed user accounts are not covered. Smart cards and Windows Hello create the same events for users.
- Names can differ in case between the two events, such as `DC01$` and `dc01$`. If your tool treats these as different, convert them to lower case first.

## When it alerts

1. Compare `IpAddress` in event 4768 with the computer's real address, ignoring a leading `::ffff:`. A different address usually means someone else used the certificate.
2. On the server that hosts `/certsrv`, look in the IIS log for a `POST` to `/certsrv/certfnsh.asp` by that computer account. Computers do not normally use this page. The `c-ip` value on the same line is the address of the relay. The log is in `C:\inetpub\logs\LogFiles` by default, with times in UTC. If there is no such line, the certificate may have been obtained another way, so continue with the next step.
3. Isolate the relay and any other machine that used the certificate before you change anything else. Leave them switched on, because their memory is evidence. If step 1 shows the computer's own address, investigate that computer first. Until web enrollment is fixed (see [Fix](#fix)), an attacker can get a new certificate the same way.
4. On the certificate server, open the Certification Authority console (`certsrv.msc`) and find `CertSerialNumber` under Issued Certificates. Also look for other certificates issued to the same account since the attack began. If the certificate is not listed, it may be self-made. In that case, look at `msDS-KeyCredentialLink` on the account. Windows can add a key there by itself, so save a copy of the whole value first, then remove a key you cannot explain.
5. Revoke every certificate you cannot explain and publish a new revocation list. Domain controllers may accept them until they fetch the new list.
6. Reset the computer's password, because the certificate also gives the attacker the password hash. Windows keeps the previous password too, so reset it twice, the second time after the first change has reached all domain controllers.
   - On an ordinary computer, open Windows PowerShell as administrator and run `Reset-ComputerMachinePassword -Credential (Get-Credential)`. Enter a domain account that may reset this computer's password. Never run it on a domain controller, because it can break replication.
   - On a domain controller, use `netdom resetpwd` and follow [Microsoft's steps](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/use-netdom-reset-domain-controller-password).

   Do not use "Reset Account" in Active Directory Users and Computers, which can cut the computer off from the domain. A ticket the attacker already has can keep working after the reset, for 10 hours by default and longer if it is renewed.
7. Look for logons by that account from the same address (event 4624), then for event 4662 with the same logon ID. That is a sign of DCSync. Domain controllers also write event 4662 in normal work, and without an auditing entry on the domain it may be missing.
8. If the account is a domain controller, assume every password hash was copied and start your domain recovery plan.

## Fix

Follow Microsoft's guide, [KB5005413](https://support.microsoft.com/help/5005413): turn on Extended Protection for the enrollment pages, require HTTPS and turn off NTLM there. Extended Protection only works together with HTTPS.

If nobody uses web enrollment, remove only the role service "Certification Authority Web Enrollment". Do not remove AD CS itself, which includes your certificate authority.

Windows Server 2025 turns Extended Protection on by default for AD CS. Older servers need it turned on by hand.
