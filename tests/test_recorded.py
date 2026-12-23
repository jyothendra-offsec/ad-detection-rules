"""Run every rule on public recordings of real attacks and check which ones alert.

pip install -r requirements.txt
python3 tests/test_recorded.py

The first run downloads about 33 MB to .cache/. The recordings belong to their
authors and stay out of this repository. See recordings.yml for the sources.
"""
from datetime import datetime
from hashlib import sha256
from html import unescape
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen
import json
import re
import sys

from evtx import PyEvtxParser
import yaml

from engine import RULES, alerts, load

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".cache"
# Some recordings hold the text of the event, not its fields. Text label -> field name.
LABELS = {
    "Account Name": "TargetUserName", "Logon Account": "TargetUserName", "Service Name": "ServiceName",
    "Client Address": "IpAddress", "Source Workstation": "Workstation", "Result Code": "Status",
    "Failure Code": "Status", "Error Code": "Status", "Ticket Encryption Type": "TicketEncryptionType",
    "Pre-Authentication Type": "PreAuthType",
}


def download(url, digest):
    """Return the recording from .cache/, or fetch it if it is missing or incomplete."""
    file = CACHE / digest
    if not file.exists() or sha256(file.read_bytes()).hexdigest() != digest:
        try:
            with urlopen(quote(url, safe=":/"), timeout=120) as response:
                data = response.read()
        except OSError as error:
            sys.exit(f"Could not download {url}\n{error}")
        if sha256(data).hexdigest() != digest:
            sys.exit(f"Wrong SHA-256, the file has changed: {url}")
        CACHE.mkdir(exist_ok=True)
        file.write_bytes(data)
    return file


def read_evtx(file):
    """Windows event log files."""
    for record in PyEvtxParser(str(file)).records_json():
        event = json.loads(record["data"])["Event"]
        system, data = event["System"], event.get("EventData") or {}
        number = system["EventID"]
        yield {**data, "EventID": number["#text"] if isinstance(number, dict) else number,
               "timestamp": system["TimeCreated"]["#attributes"]["SystemTime"]}


def read_xml(text):
    """One XML event after another."""
    for event in re.findall(r"<Event .*?</Event>", text, re.S):
        event = event.replace('"', "'")
        fields = {name: unescape(value) for name, value in re.findall(r"<Data Name='(.*?)'>(.*?)</Data>", event, re.S)}
        yield {**fields, "EventID": re.search(r"<EventID.*?>(\d+)<", event)[1],
               "timestamp": re.search(r"SystemTime='(.*?)'", event)[1]}


def read_text(text):
    """The text Event Viewer shows. Each event starts with a date."""
    for event in re.split(r"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M)", text)[1:]:
        fields = dict(re.findall(r"(?m)^\s*([\w -]+):[ \t]+(\S.*?)\s*$", event))
        yield {**{LABELS[label]: value for label, value in fields.items() if label in LABELS},
               "EventID": re.search(r"EventCode=(\d+)", event)[1],
               "timestamp": datetime.strptime(event[:22], "%m/%d/%Y %I:%M:%S %p").isoformat()}


def read(file):
    if file.read_bytes()[:7] == b"ElfFile":
        return list(read_evtx(file))
    text = file.read_text(encoding="utf-8", errors="replace")
    return list(read_xml(text) if "<Event xmlns" in text else read_text(text))


rule_files = sorted(p.name for p in RULES.glob("*.yml"))
book = yaml.safe_load((HERE / "recordings.yml").read_text(encoding="utf-8"))
failed, proven = 0, set()
for item in book["recordings"]:
    events = read(download(book["sources"][item["source"]] + item["path"], item["sha256"]))
    events = [e for e in events if item.get("after", "") <= e["timestamp"] < item.get("until", "9")]
    db = load(events)
    got = [rule for rule in rule_files if alerts(rule, db)]
    proven.update(got)
    failed += got != sorted(item["alerts"])
    print(f"{'PASS' if got == sorted(item['alerts']) else 'FAIL'}  {item['name']:<36} {len(events):>6} events  "
          f"{', '.join(rule.removesuffix('.yml') for rule in got) or 'no alert'}")
if unproven := set(rule_files) - proven:
    print(f"\nNo recorded attack yet for: {', '.join(sorted(unproven))}")
print(f"\n{failed} failed" if failed else "\nAll checks passed")
sys.exit(bool(failed))
