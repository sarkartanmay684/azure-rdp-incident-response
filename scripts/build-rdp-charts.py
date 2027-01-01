"""Redraw four case charts from the public tables. No private event logs needed."""
import argparse
import csv
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt

UTC = timezone.utc
DATA = Path(__file__).resolve().parents[1] / "analysis"


def table(stem):
    with (DATA / (stem + ".csv")).open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def run(chart_dir):
    by_hour = {datetime.fromisoformat(r["HourUTC"]): int(r["Failures"])
               for r in table("failures-per-hour")}
    hours = sorted(by_hour)
    peak = max(hours, key=by_hour.get)
    top_ips = [(r["Source"].replace("[.]", "."), int(r["Failures"]))
               for r in table("failure-only-sources") if "[.]" in r["Source"]]
    user_rows = [(r["NameOrBucket"], int(r["Failures"]))
                 for r in table("failures-by-username") if int(r["DistinctNames"]) == 1]
    bins = table("cadence-bins")
    labels = [r["IntervalSeconds"] for r in bins]
    counts = [int(r["Count"]) for r in bins]
    focus_band = counts[labels.index("90 to 100")]
    focus_ip = "51.89.111.170"
    chart_dir.mkdir(parents=True, exist_ok=False)

    def save(fig, name):
        fig.savefig(chart_dir / name, dpi=180, bbox_inches="tight")
        plt.close(fig)

    def bars(rows, title, name):
        labels, counts = zip(*rows)
        fig, ax = plt.subplots(figsize=(9, 5), layout="constrained")
        marks = ax.barh(labels, counts, color="#285f85")
        ax.invert_yaxis()
        ax.set(title=title, xlabel="Security 4625 events", xlim=(0, max(counts) * 1.2))
        ax.bar_label(marks, labels=[f"{n:,}" for n in counts], padding=4)
        save(fig, name)

    fig, ax = plt.subplots(figsize=(11, 4), layout="constrained")
    ax.plot(hours, [by_hour[h] for h in hours], color="#285f85")
    ax.scatter([peak], [by_hour[peak]], color="#ad5027", zorder=3)
    locator = mdates.AutoDateLocator(tz=UTC)
    ax.xaxis.set_major_locator(locator)
    ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator, tz=UTC))
    ax.set(title="Security 4625 failures per hour", xlabel="Hour (UTC)",
           ylabel="Failed logon events")
    save(fig, "failures-per-hour.png")
    bars(top_ips, "Top source IPs (authorized admin excluded)", "top-source-ips.png")
    bars(user_rows[:10], "Top attempted usernames", "top-attempted-usernames.png")

    fig, ax = plt.subplots(figsize=(10, 4), layout="constrained")
    ax.bar(labels, counts, color=["#285f85"] * 3 + ["#ad5027"] + ["#285f85"] * 2)
    ax.set(title=f"{focus_ip}: {focus_band:,}/{sum(counts):,} within-campaign gaps were 90-100 s",
           xlabel="Seconds between consecutive failed logon events", ylabel="Intervals")
    save(fig, f"cadence-{focus_ip}.png")

    print(f"Four charts written to {chart_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_chart_folder", type=Path)
    args = parser.parse_args()
    try:
        run(args.new_chart_folder)
    except FileExistsError:
        parser.error("Select a new output folder; existing charts will not be overwritten.")
