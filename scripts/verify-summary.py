"""Check the public case tables. Does not validate an operator's identity."""
import csv
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "analysis"


def load(name):
    with (DATA / (name + ".csv")).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def total(rows, column):
    return sum(int(r[column]) for r in rows)


def check(ok, title):
    if not ok:
        raise SystemExit("FAILED: " + title)
    print("OK:", title)


def main():
    hours = load("failures-per-hour")
    ts = [datetime.fromisoformat(r["HourUTC"]) for r in hours]
    check(len(ts) == 114 and all(b - a == timedelta(hours=1) for a, b in zip(ts, ts[1:])),
          "114 consecutive hourly bins")
    check(all(int(r["Client"]) + int(r["DC"]) == int(r["Failures"]) for r in hours)
          and [total(hours, k) for k in ["Client", "DC", "Failures"]] == [30544, 5168, 35712],
          "30,544 client + 5,168 DC = 35,712 failures")
    peak = max(hours, key=lambda r: int(r["Failures"]))
    check((peak["HourUTC"], peak["Failures"]) == ("2026-09-10T04:00:00Z", "1411"),
          "1,411 failures at 04:00 UTC on 10 September")
    ips = load("failure-only-sources")
    check(len(ips) == len({r["Source"] for r in ips}) == 60 and total(ips, "Failures") == 35697
          and total(hours, "Failures") - total(ips, "Failures") == 15,
          "60 failure-only addresses plus 15 recorded administration failures")
    users = load("failures-by-username")
    check(total(users, "DistinctNames") == 684 and total(users, "Failures") == 35712
          and sum(int(r["Failures"]) for r in users if r["DistinctNames"] == "0") == 4,
          "684 normalized names and four unnamed failures")
    focus = next(r for r in ips if r["Source"] == "51[.]89[.]111[.]170")
    bins = load("cadence-bins")
    band = next(int(r["Count"]) for r in bins if r["IntervalSeconds"] == "90 to 100")
    check(int(focus["Failures"]) - int(focus["Bursts"]) == int(focus["Gaps"])
          == total(bins, "Count") == 2077 and band == int(focus["Gaps90To100"]) == 637,
          "637 of 2,077 within-burst intervals lasted 90 to 100 seconds")
    groups = load("access-review")
    success = [r for r in groups if r["LogonType10UTC"]]
    check(len(groups) == 27 and Counter(r["Host"] for r in success) == {"Client": 6, "DC": 5}
          and all(bool(r["LogonType10UTC"]) == ("4624" in r["EventIDs"].split(";")) for r in groups),
          "11 remote-interactive events in 27 groups")
    check([r["Group"] for r in success if int(r["PriorFailures30m"]) >= 3] == ["G14", "G16"],
          "two review groups match the proposed three-failure threshold")
    changes = load("account-group-changes")
    check(Counter(r["Classification"] for r in changes) == {"Authorized test": 14, "Unknown": 26}
          and Counter(r["Host"] for r in changes) == {"Client": 3, "DC": 37},
          "40 account and group records: 14 confirmed tests and 26 unknown")
    pair = [r for r in changes if r["Target/member"] == "Test-B" and r["Group"] == "Administrators"]
    check([r["Event ID"] for r in pair] == ["4732", "4733"]
          and round((datetime.fromisoformat(pair[1]["Timestamp UTC"]) -
                     datetime.fromisoformat(pair[0]["Timestamp UTC"])).total_seconds(), 2) == 29.28,
          "Test-B membership lasted 29.28 seconds")


if __name__ == "__main__":
    main()
