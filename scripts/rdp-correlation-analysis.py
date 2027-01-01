"""Offline triage of a single, non-overlapping EvtxECmd CSV. Python 3.11+.

Outputs are PRIVATE analyst worksheets, not publication files. Grouping is
for navigation, not attribution. No user or source address is pre-approved.
"""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path

SECURITY = {"4624", "4625", "4778", "4779"}
RDS = {"1149": "RemoteConnectionManager", "21": "LocalSessionManager", "25": "LocalSessionManager"}
NEEDED = {"Computer", "TimeCreated", "EventId", "EventRecordId", "Channel", "Provider", "Payload"}
TEN = timedelta(seconds=10)


def clean(value):
    return str(value or "").strip()


def net_address(value):
    try:
        addr = ipaddress.ip_address(clean(value))
    except ValueError:
        return ""
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return "" if addr.is_loopback or addr.is_unspecified else str(addr)


def parse_event(row, allow_utc):
    eid = row["EventId"].strip()
    if eid in SECURITY:
        if row["Channel"].casefold() != "security":
            return
    elif eid in RDS:
        if RDS[eid].casefold() not in row["Provider"].casefold():
            return
    else:
        return
    stamp = datetime.fromisoformat(row["TimeCreated"].strip())
    if stamp.tzinfo is None:
        if not allow_utc:
            raise ValueError("Offset missing. Check EVTX SystemTime before using --naive-utc.")
        stamp = stamp.replace(tzinfo=timezone.utc)
    obj = json.loads(row["Payload"])
    obj = obj.get("Event", obj)
    session, kind, domain = "", "", ""
    if eid in SECURITY:
        items = obj["EventData"]["Data"]
        if isinstance(items, dict):
            items = [items]
        fields = {item["@Name"]: clean(item.get("#text")) for item in items}
        if eid in {"4624", "4625"}:
            kind = fields["LogonType"]
            if eid == "4624" and kind != "10":
                return
            user, addr = fields.get("TargetUserName"), fields.get("IpAddress")
            domain = fields.get("TargetDomainName", "")
            session = fields.get("TargetLogonId", "")
        else:
            user, addr = fields.get("AccountName"), fields.get("ClientAddress")
            domain = fields.get("AccountDomain", "")
            session = fields.get("LogonID", "")
    else:
        fields = obj["UserData"]["EventXML"]
        if eid == "1149":
            user, addr = fields.get("Param1"), fields.get("Param3")
            domain = clean(fields.get("Param2"))
        else:
            user, addr = fields.get("User"), fields.get("Address")
            session = clean(fields.get("SessionID"))
    computer = clean(row["Computer"]).casefold()
    # Two exports shared an early Computer label. Preserve the acquisition
    # boundary using this case's per-host filename convention.
    filename = clean(row.get("SourceFile")).replace("\\", "/").split("/")[-1].casefold()
    host = next((prefix for prefix in ("client-01", "domain-controller-01")
                 if filename.startswith(prefix + "-")), computer)
    if not host:
        raise ValueError("Missing destination host.")
    name = clean(user).casefold().replace("/", "\\").rsplit("\\", 1)[-1].split("@", 1)[0]
    # The raw name/domain remain available to disambiguate normalized names.
    return dict(utc=stamp.astimezone(timezone.utc), host=host, computer=computer, id=eid,
                record=row["EventRecordId"], logon_type=kind, address=clean(addr),
                ip=net_address(addr), account=clean(user), domain=domain,
                name="" if name == "-" else name, session=session)


def load_events(path, allow_utc):
    csv.field_size_limit(32 * 1024 * 1024)
    events = []
    with path.open(encoding="utf-8-sig", newline="") as src:
        data = csv.DictReader(src)
        if missing := NEEDED - set(data.fieldnames or []):
            raise ValueError(f"Missing fields: {sorted(missing)}")
        for row in data:
            try:
                event = parse_event(row, allow_utc)
            except (KeyError, ValueError, TypeError, AttributeError) as exc:
                raise ValueError(f"Check input at CSV line {data.line_num}: {exc}") from exc
            if event:
                events.append(event)
    if not events:
        raise ValueError("No matching events. Check the log selection and fields.")
    return sorted(events, key=lambda e: e["utc"])


def clusters(events):
    """Same host, source and normalized name. Do not merge missing identifiers."""
    groups, latest = [], {}
    failed = defaultdict(list)
    for event in events:
        key = (event["host"], event["ip"], event["name"])
        if not all(key):
            continue  # Included in events.csv; requires individual review.
        when = event["utc"]
        if event["id"] == "4625":
            failed[key].append(when)
            continue
        if event["id"] == "4779":
            continue  # Disconnects are context, never new access.
        if key not in latest or when - latest[key][-1]["utc"] > TEN:
            latest[key] = []
            groups.append((key, latest[key]))
        latest[key].append(event)

    for key, group in groups:
        start = group[0]["utc"]
        times = failed[key]
        prior = bisect_right(times, start) - bisect_left(times, start - timedelta(minutes=30))
        yield dict(start_utc=start, host=key[0], ip=key[1], name=key[2],
                   failures_prior_30m=prior,
                   event_ids=";".join(e["id"] for e in group),
                   type10_count=sum(e["id"] == "4624" for e in group),
                   disposition="Review required")


def cell(value):
    if isinstance(value, datetime):
        return value.isoformat(timespec="microseconds").replace("+00:00", "Z")
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_csv(path, fields, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: cell(v) for k, v in row.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("new_private_folder", type=Path)
    parser.add_argument("--naive-utc", action="store_true",
                        help="Treat offsetless times as UTC only after verification")
    args = parser.parse_args()
    try:
        events = load_events(args.export, args.naive_utc)
        groups = list(clusters(events))
        dest = args.new_private_folder
        dest.mkdir(parents=True, exist_ok=False)
        write_csv(dest / "events.csv", list(events[0]), events)
        write_csv(dest / "groups.csv", ["start_utc", "host", "ip", "name", "failures_prior_30m",
                                        "event_ids", "type10_count", "disposition"], groups)
    except (OSError, csv.Error, ValueError) as err:
        parser.exit(1, f"Stopped: {err}\n")
    print("Events by ID (4624 restricted to type 10):", dict(Counter(e["id"] for e in events)))
    print("With missing/unusable source or user, by ID:",
          dict(Counter(e["id"] for e in events if not e["ip"] or not e["name"])))
    print("Candidate groups:", len(groups))
    print("Review events.csv including ungrouped rows and disconnects. Keep both CSVs private.")


if __name__ == "__main__":
    main()
