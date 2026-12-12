"""Normalize the three public CSV releases used by the local preview.

Run from the repo root with --refresh to download, or omit the flag to
validate and reprocess the cached files. No personal data fields are needed.
"""
import argparse
import csv
import hashlib
import json
import re
import shutil
import tempfile
import urllib.request
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path

BASE = Path(__file__).resolve().parents[2] / "out" / "preview-snapshot"
FILES = {
    "ca": "https://oag.ca.gov/privacy/databreach/list-export",
    "wa": "https://data.wa.gov/api/views/sb4j-ca4h/rows.csv?accessType=DOWNLOAD",
    "uk": "https://cy.ico.org.uk/media2/iivgw0b0/data-security-incidents-trends-download-q1-2019-to-q3-2026.csv",
}


def read_rows(path):
    with path.open(newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f, strict=True)
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path.name} changed field count at row {reader.line_num}")
            yield row


def reports_uk(path, cutoff):
    # The ICO repeats each reference for each combination of data/subject
    # types. Keep one reference, with a single quarter, category and type.
    unique = {}
    for row in read_rows(path):
        key = row["BI Reference"].strip()
        year, quarter = int(row["Year"]), row["Quarter"]
        kind = row["Incident Category"]
        if not key or not re.fullmatch(r"Qtr [1-4]", quarter) or kind not in {"Cyber", "Non Cyber"}:
            raise ValueError("Unexpected ICO report format")
        value = (year, int(quarter[-1]), kind, row["Incident Type"])
        if unique.setdefault(key, value) != value:
            raise ValueError(f"Conflicting classifications for {key}")
    counts = defaultdict(Counter)
    for year, q, category, detail in unique.values():
        # Include only full quarters published before this snapshot.
        if year < 2021 or year * 4 + q > cutoff.year * 4 + (cutoff.month - 1) // 3:
            continue
        counts[(year, q, category)][detail] += 1
    if (2026, 3, "Cyber") not in counts:
        raise ValueError("Missing the Q3 2026 ICO release")
    rows = []
    for year, q in sorted({(y, q) for y, q, _ in counts}):
        if any((year, q, cat) not in counts for cat in ("Cyber", "Non Cyber")):
            raise ValueError("Missing a UK classification")
        rows.append({"year": year, "q": q, "cyber": counts[(year, q, "Cyber")],
                     "other": counts[(year, q, "Non Cyber")]})
    return {"quarters": rows, "references": len(unique)}


def state_notices(path, source, cutoff):
    end = cutoff.replace(day=1)
    kept = {}
    latest = date.min
    for row in read_rows(path):
        if source == "wa":
            submitted = row["DateSubmitted"].split()[0]
            name = row["Name"]
            key = row["Id"].strip()
            if not key:
                raise ValueError("Missing Washington notice ID")
        else:
            submitted = row["Reported Date"]
            name = row["Organization Name"]
            # There is no ID on the California export. Collapse identical
            # rows only. Similar names and multiple notices are not events.
            key = hashlib.sha256(json.dumps(list(row.values())).encode()).hexdigest()[:20]
        day = datetime.strptime(submitted, "%m/%d/%Y").date()
        latest = max(latest, day)
        if day >= end or day.year < end.year - 5:
            continue
        item = {"id": source + "-" + key, "date": day.isoformat(),
                "name": name.strip() or "Unnamed organization"}
        if source == "wa":
            item["category"] = row["DataBreachCause"]
        if kept.setdefault(key, item) != item:
            raise ValueError(f"Inconsistent {source} notice {key}")
    if latest < end or not kept:
        raise ValueError(f"{source} file does not cover the last completed month")
    return {"rows": sorted(kept.values(), key=lambda r: (r["date"], r["id"]), reverse=True),
            "through": cutoff.isoformat()}


def generate(refresh):
    cutoff = date.fromisoformat(json.loads((BASE / "sweep.json").read_text(encoding="utf-8-sig"))[-1]["finished_at"][:10])
    result = {"asOf": cutoff.isoformat()}
    with tempfile.TemporaryDirectory(dir=BASE) as temporary:
        staging = Path(temporary)
        for source, url in FILES.items():
            path = (staging if refresh else BASE) / f"{source}.csv"
            if refresh:
                request = urllib.request.Request(url, headers={
                    "User-Agent": "gcdRadar/1.0 (public breach statistics)",
                    "Accept": "text/csv, application/octet-stream, */*;q=0.1",
                })
                with urllib.request.urlopen(request, timeout=90) as response, path.open("wb") as out:
                    shutil.copyfileobj(response, out)
            stats = reports_uk(path, cutoff) if source == "uk" else state_notices(path, source, cutoff)
            stats["csv"] = url
            stats["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            result[source] = stats
            print(source, stats.get("references") or len(stats["rows"]), stats["sha256"][:12])
        target = staging / "registries.json"
        target.write_text(json.dumps(result, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
        # A failed fetch or schema check leaves the working dashboard intact.
        if refresh:
            for key in FILES:
                (staging / f"{key}.csv").replace(BASE / f"{key}.csv")
        target.replace(BASE / target.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true")
    generate(parser.parse_args().refresh)
