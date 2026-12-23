"""Run every rule against made-up Windows events and check when it alerts.

pip install -r requirements.txt
python3 tests/test_rules.py
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import sys

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

RULES = Path(__file__).resolve().parents[1] / "rules"
START = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
COLUMNS = ("timestamp", "EventID", "Status", "TargetUserName", "ServiceName",
           "TicketEncryptionType", "PreAuthType", "IpAddress")
RC4, AES = "0x17", "0x12"


def tgs(service, minute=0, user="analyst.lab", enc=AES, status="0x0"):
    """Event 4769: a service ticket request."""
    return (START + timedelta(minutes=minute)).isoformat(), 4769, status, f"{user}@CORP.LAB.TEST", service, enc, None, "::ffff:10.77.30.50"


def tgt(preauth, enc=AES, status="0x0"):
    """Event 4768: a ticket-granting ticket request."""
    return START.isoformat(), 4768, status, "legacy.lab", "krbtgt", enc, preauth, "::ffff:10.77.30.50"


# rule file: [(case, should it alert, events)]
CASES = {
    "kerberoasting_rc4.yml": [
        ("RC4 ticket for a service account", True, [tgs("svc_web_lab", enc=RC4)]),
        ("AES ticket for a service account", False, [tgs("svc_web_lab")]),
        ("RC4 ticket for a computer account", False, [tgs("SRV01$", enc=RC4)]),
        ("RC4 ticket for krbtgt", False, [tgs("krbtgt", enc=RC4)]),
        ("RC4 request that failed", False, [tgs("svc_web_lab", enc=RC4, status="0xe")]),
    ],
    "kerberoasting_many_services.yml": [
        ("5 services in 4 minutes, AES", True, [tgs(f"svc_{i}", i) for i in range(5)]),
        ("4 services in 3 minutes", False, [tgs(f"svc_{i}", i) for i in range(4)]),
        ("same service 20 times", False, [tgs("svc_web_lab", i / 10) for i in range(20)]),
        ("5 users, one service each", False, [tgs(f"svc_{i}", user=f"user{i}") for i in range(5)]),
        ("5 computer accounts", False, [tgs(f"SRV0{i}$") for i in range(5)]),
        ("requests made by a computer", False, [tgs(f"svc_{i}", user="WS01$") for i in range(5)]),
        ("blind spot: 5 services in 40 minutes", False, [tgs(f"svc_{i}", i * 10) for i in range(5)]),
    ],
    "asrep_roasting.yml": [
        ("no preauthentication, RC4", True, [tgt(0, RC4)]),
        ("no preauthentication, AES", True, [tgt(0)]),
        ("normal logon with preauthentication", False, [tgt(2)]),
        ("request that failed", False, [tgt(0, status="0x19")]),
    ],
}


def alerts(rule_file, events):
    rules = SigmaCollection.from_yaml((RULES / rule_file).read_text(encoding="utf-8"))
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs ({', '.join(COLUMNS)})")
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(COLUMNS))})", events)
    queries = sqliteBackend().convert(rules)
    return any(db.execute(q).fetchone() for q in queries)


failed = 0
untested = {p.name for p in RULES.glob("*.yml")} - CASES.keys()
for name in sorted(untested):
    failed += 1
    print(f"FAIL  {name} has no test cases")
for rule_file, cases in CASES.items():
    print(rule_file)
    for label, expected, events in cases:
        got = alerts(rule_file, events)
        failed += got != expected
        print(f"  {'PASS' if got == expected else 'FAIL'}  {label:<38} {'alert' if got else 'no alert'}")
print(f"\n{failed} failed" if failed else "\nAll checks passed")
sys.exit(bool(failed))
