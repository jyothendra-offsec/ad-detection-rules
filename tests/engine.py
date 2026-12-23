"""Run a Sigma rule on a list of Windows events. Used by both test scripts.

An event is a dict with the field names Windows uses, for example
{"timestamp": "2026-01-05T09:00:00Z", "EventID": 4769, "ServiceName": "svc_web_lab"}.
"""
from pathlib import Path
import sqlite3

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

RULES = Path(__file__).resolve().parents[1] / "rules"
# Every event field the rules read. Add new ones here.
FIELDS = {
    "timestamp": "TEXT", "EventID": "INTEGER", "Status": "TEXT", "TargetUserName": "TEXT",
    "ServiceName": "TEXT", "TicketEncryptionType": "TEXT", "PreAuthType": "INTEGER",
    "IpAddress": "TEXT", "Workstation": "TEXT",
    "ObjectClass": "TEXT", "AttributeLDAPDisplayName": "TEXT", "AttributeValue": "TEXT", "OperationType": "TEXT",
    "GroupMembership": "TEXT",
}


def load(events):
    """Put the events in an in-memory table."""
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs ({', '.join(f'{name} {kind}' for name, kind in FIELDS.items())})")
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(FIELDS))})",
                   ([event.get(name) for name in FIELDS] for event in events))
    return db


def alerts(rule_file, db):
    """How many alerts the rule raises on the loaded events."""
    rules = SigmaCollection.from_yaml((RULES / rule_file).read_text(encoding="utf-8"))
    return sum(len(db.execute(query).fetchall()) for query in sqliteBackend().convert(rules))
