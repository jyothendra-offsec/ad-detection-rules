"""Run every rule on made-up events and check when it alerts, and when it does not.

pip install -r requirements.txt
python3 tests/test_rules.py
"""
from datetime import datetime, timedelta, timezone
import sys

from engine import RULES, alerts, load

START = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
RC4, AES = "0x17", "0x12"
LAB = "::ffff:10.77.30.50"


def event(number, minute=0, **fields):
    return {"timestamp": (START + timedelta(minutes=minute)).isoformat(), "EventID": number, **fields}


def tgs(service, minute=0, user="analyst.lab", enc=AES, status="0x0", ip=LAB):
    """Event 4769: a service ticket request."""
    return event(4769, minute, TargetUserName=f"{user}@CORP.LAB.TEST", ServiceName=service,
                 TicketEncryptionType=enc, Status=status, IpAddress=ip)


def tgt(preauth, enc=AES, status="0x0"):
    """Event 4768: a ticket-granting ticket request."""
    return event(4768, TargetUserName="legacy.lab", ServiceName="krbtgt", PreAuthType=preauth,
                 TicketEncryptionType=enc, Status=status, IpAddress=LAB)


def cert_tgt(user="DC01$", minute=0, preauth=16, status="0x0", ip=LAB):
    """Event 4768: a ticket-granting ticket request made with a certificate."""
    return event(4768, minute, TargetUserName=user, ServiceName="krbtgt", PreAuthType=preauth,
                 TicketEncryptionType=AES, Status=status, IpAddress=ip)


def krb_fail(user, minute=0, number=4771, status="0x18", ip=LAB):
    """Event 4771 or 4768: a failed Kerberos logon."""
    return event(number, minute, TargetUserName=user, Status=status, IpAddress=ip)


def ntlm(user, minute=0, status="0x0", host="DC01"):
    """Event 4776: an NTLM logon checked by a domain controller."""
    return event(4776, minute, TargetUserName=user, Status=status, Workstation=host)


def ntlm_fail(user, minute=0, status="0xc000006a", host="AUDIT01"):
    """Event 4776: a failed NTLM logon."""
    return event(4776, minute, TargetUserName=user, Status=status, Workstation=host)


def created(object_class):
    """Event 5137: a directory object was created."""
    return event(5137, ObjectClass=object_class)


ADDED, REMOVED = "%%14674", "%%14675"


def change(attribute, value, operation=ADDED):
    """Event 5136: an attribute of a directory object was changed."""
    return event(5136, AttributeLDAPDisplayName=attribute, AttributeValue=value, OperationType=operation)


DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"


def member_logon(user, *groups):
    """Event 4627: the groups of an account that logged on."""
    return event(4627, TargetUserName=user, GroupMembership="".join(f"\n\t\t%{{{group}}}" for group in groups))


# rule file: [(case, should it alert, events)]
CASES = {
    "kerberoasting_rc4.yml": [
        ("RC4 ticket for a service account", True, [tgs("svc_web_lab", enc=RC4)]),
        ("RC4 export ticket for a service account", True, [tgs("svc_web_lab", enc="0x18")]),
        ("AES ticket for a service account", False, [tgs("svc_web_lab")]),
        ("RC4 ticket for a computer account", False, [tgs("SRV01$", enc=RC4)]),
        ("RC4 ticket for krbtgt", False, [tgs("krbtgt", enc=RC4)]),
        ("RC4 request that failed", False, [tgs("svc_web_lab", enc=RC4, status="0xe")]),
    ],
    "kerberoasting_many_services.yml": [
        ("5 services in just under 5 minutes, AES", True, [tgs(f"svc_{i}", i * 1.2) for i in range(5)]),
        ("4 services in 3 minutes", False, [tgs(f"svc_{i}", i) for i in range(4)]),
        ("4 services and krbtgt", False, [tgs(name) for name in ("svc_0", "svc_1", "svc_2", "svc_3", "krbtgt")]),
        ("same service 20 times", False, [tgs("svc_web_lab", i / 10) for i in range(20)]),
        ("5 users, one service each", False, [tgs(f"svc_{i}", user=f"user{i}") for i in range(5)]),
        ("5 computer accounts", False, [tgs(f"SRV0{i}$") for i in range(5)]),
        ("5 requests that failed", False, [tgs(f"svc_{i}", status="0x7") for i in range(5)]),
        ("blind spot: requests by a computer", False, [tgs(f"svc_{i}", user="WS01$") for i in range(5)]),
        ("blind spot: 5 services in 6 minutes", False, [tgs(f"svc_{i}", i * 1.5) for i in range(5)]),
        ("blind spot: new address each time", False, [tgs(f"svc_{i}", ip=f"::ffff:10.77.30.{i}") for i in range(5)]),
    ],
    "asrep_roasting.yml": [
        ("no preauthentication, RC4", True, [tgt(0, RC4)]),
        ("no preauthentication, AES", True, [tgt(0)]),
        ("normal logon with preauthentication", False, [tgt(2)]),
        ("request that failed", False, [tgt(0, status="0x19")]),
    ],
    "adcs_relay_certificate_logon.yml": [
        ("computer uses a certificate", True, [cert_tgt()]),
        ("certificate, type 15", True, [cert_tgt(preauth=15)]),
        ("certificate, type 17", True, [cert_tgt(preauth=17)]),
        ("domain controller asks itself", False, [cert_tgt(ip="::1"), cert_tgt(ip="127.0.0.1")]),
        ("computer uses its password", False, [cert_tgt(preauth=2)]),
        ("user uses a smart card", False, [cert_tgt("alice.lab")]),
        ("certificate was rejected", False, [cert_tgt(status="0x42")]),
    ],
    "adcs_relay_ntlm_and_certificate.yml": [
        ("NTLM, certificate 1 minute later", True, [ntlm("DC01$"), cert_tgt(minute=1)]),
        ("NTLM, certificate just under 15 minutes later", True, [ntlm("DC01$"), cert_tgt(minute=14.9)]),
        ("logged in reverse order", True, [cert_tgt(), ntlm("DC01$", 1)]),
        ("NTLM, certificate type 15", True, [ntlm("DC01$"), cert_tgt(minute=1, preauth=15)]),
        ("NTLM, certificate type 17", True, [ntlm("DC01$"), cert_tgt(minute=1, preauth=17)]),
        ("NTLM only", False, [ntlm("DC01$"), ntlm("DC01$", 1)]),
        ("certificate only, used twice", False, [cert_tgt(), cert_tgt(minute=1)]),
        ("NTLM, ticket under another event ID", False, [ntlm("DC01$"), {**cert_tgt(minute=1), "EventID": 1}]),
        ("two different computers", False, [ntlm("SRV01$"), cert_tgt(minute=1)]),
        ("NTLM logon failed", False, [ntlm("DC01$", status="0xc000006a"), cert_tgt(minute=1)]),
        ("domain controller asks itself", False,
         [ntlm("DC01$"), cert_tgt(minute=1, ip="::1"), cert_tgt(minute=1, ip="127.0.0.1")]),
        ("certificate was rejected", False, [ntlm("DC01$"), cert_tgt(minute=1, status="0x42")]),
        ("password ticket after NTLM", False, [ntlm("DC01$"), cert_tgt(minute=1, preauth=2)]),
        ("user with a smart card", False, [ntlm("alice.lab"), cert_tgt("alice.lab", 1)]),
        ("blind spot: certificate after 16 minutes", False, [ntlm("DC01$"), cert_tgt(minute=16)]),
    ],
    "dmsa_created.yml": [
        ("new dMSA", True, [created("msDS-DelegatedManagedServiceAccount")]),
        ("new group managed service account", False, [created("msDS-GroupManagedServiceAccount")]),
        ("new user", False, [created("user")]),
    ],
    "dmsa_linked_to_account.yml": [
        ("link written on the dMSA", True, [change("msDS-ManagedAccountPrecededByLink", "CN=Administrator")]),
        ("link written on the other account", True, [change("msDS-SupersededManagedAccountLink", "CN=new_dmsa")]),
        ("link removed", False, [change("msDS-ManagedAccountPrecededByLink", "CN=Administrator", REMOVED)]),
        ("other attribute of a dMSA", False, [change("description", "web server")]),
    ],
    "dmsa_state_written.yml": [
        ("state 2 written on a dMSA", True, [change("msDS-DelegatedMSAState", "2")]),
        ("state 0, new dMSA", False, [change("msDS-DelegatedMSAState", "0")]),
        ("state 1, migration started", False, [change("msDS-DelegatedMSAState", "1")]),
        ("state 3, standalone dMSA", False, [change("msDS-DelegatedMSAState", "3")]),
        ("state 2 removed", False, [change("msDS-DelegatedMSAState", "2", REMOVED)]),
        ("state 2 on the replaced account", False, [change("msDS-SupersededServiceAccountState", "2")]),
        ("other attribute with the value 2", False, [change("description", "2")]),
    ],
    "dmsa_admin_logon.yml": [
        ("dMSA with Domain Admins", True, [member_logon("new_dmsa$", f"{DOMAIN}-515", f"{DOMAIN}-512")]),
        ("dMSA with Schema Admins", True, [member_logon("new_dmsa$", f"{DOMAIN}-518")]),
        ("dMSA with Enterprise Admins", True, [member_logon("new_dmsa$", f"{DOMAIN}-519")]),
        ("domain controller", False, [member_logon("DC01$", "S-1-5-32-544", f"{DOMAIN}-516", "S-1-5-9")]),
        ("group number that starts with 512", False, [member_logon("SRV01$", f"{DOMAIN}-5120")]),
        ("domain administrator", False, [member_logon("Administrator", f"{DOMAIN}-512")]),
        ("blind spot: linked to a backup account", False, [member_logon("new_dmsa$", "S-1-5-32-551")]),
    ],
    "password_spraying_kerberos.yml": [
        ("10 accounts in just under 10 minutes", True, [krb_fail(f"user{i}", i * 1.1) for i in range(10)]),
        ("10 unknown users", True, [krb_fail(f"guess{i}", number=4768, status="0x6") for i in range(10)]),
        ("5 wrong passwords, 5 unknown users", True,
         [krb_fail(f"user{i}") for i in range(5)] + [krb_fail(f"guess{i}", 1, 4768, "0x6") for i in range(5)]),
        ("9 accounts", False, [krb_fail(f"user{i}") for i in range(9)]),
        ("one account, 30 failures", False, [krb_fail("alice.lab", i / 10) for i in range(30)]),
        ("10 accounts, each from its own address", False,
         [krb_fail(f"user{i}", ip=f"::ffff:10.77.30.{100 + i}") for i in range(10)]),
        ("10 computer accounts", False, [krb_fail(f"PC{i}$") for i in range(10)]),
        ("10 successful logons", False, [krb_fail(f"user{i}", number=4768, status="0x0") for i in range(10)]),
        ("blind spot: 10 locked accounts", False,
         [krb_fail(f"user{i}", number=number, status="0x12") for i in range(10) for number in (4768, 4771)]),
        ("blind spot: 10 accounts in 11 minutes", False, [krb_fail(f"user{i}", i * 11 / 9) for i in range(10)]),
        ("blind spot: address logged in two formats", False,
         [krb_fail(f"user{i}", ip=LAB if i % 2 else LAB.removeprefix("::ffff:")) for i in range(10)]),
    ],
    "password_spraying_ntlm.yml": [
        ("10 accounts in just under 10 minutes", True, [ntlm_fail(f"user{i}", i * 1.1) for i in range(10)]),
        ("10 unknown users", True, [ntlm_fail(f"guess{i}", status="0xc0000064") for i in range(10)]),
        ("9 accounts", False, [ntlm_fail(f"user{i}") for i in range(9)]),
        ("one account, 30 failures", False, [ntlm_fail("alice.lab", i / 10) for i in range(30)]),
        ("10 computer accounts", False, [ntlm_fail(f"PC{i}$") for i in range(10)]),
        ("10 successful logons", False, [ntlm_fail(f"user{i}", status="0x0") for i in range(10)]),
        ("blind spot: 10 locked accounts", False, [ntlm_fail(f"user{i}", status="0xc0000234") for i in range(10)]),
        ("blind spot: 10 accounts in 11 minutes", False, [ntlm_fail(f"user{i}", i * 11 / 9) for i in range(10)]),
        ("blind spot: new workstation name each time", False,
         [ntlm_fail(f"user{i}", host=f"FAKE{i}") for i in range(10)]),
    ],
}

failed = 0
tested = {name for name, cases in CASES.items() if {expected for _, expected, _ in cases} == {True, False}}
untested = {p.name for p in RULES.glob("*.yml")} - tested
for name in sorted(untested):
    failed += 1
    print(f"FAIL  {name} needs a case that alerts and one that does not")
for rule_file, cases in CASES.items():
    print(rule_file)
    # Everything that alerts must stay silent when it is logged under another event ID.
    other = [{**e, "EventID": 1} for _, expected, events in cases if expected for e in events]
    cases = [*cases, ("same fields, other event ID", False, other)]
    for label, expected, events in cases:
        got = alerts(rule_file, load(events)) > 0
        failed += got != expected
        print(f"  {'PASS' if got == expected else 'FAIL'}  {label:<42} {'alert' if got else 'no alert'}")
print(f"\n{failed} failed" if failed else "\nAll checks passed")
sys.exit(bool(failed))
