"""Filters and spreadsheet exports shared by the dashboard and audit log."""

import csv
import io
from datetime import date, datetime, timezone

from storage import ScanRecord


def scan_time(record: ScanRecord) -> datetime:
    return datetime.fromisoformat(record["scanned_at"]).astimezone(timezone.utc)


def filter_scans(
    records: list[ScanRecord],
    *,
    period: tuple[date, date] | None = None,
    classification: str | None = None,
    query: str = "",
    order: str = "Newest First",
) -> list[ScanRecord]:
    needle = query.strip().casefold()
    results = []
    for record in records:
        if period and not period[0] <= scan_time(record).date() <= period[1]:
            continue
        if classification and record["classification"] != classification:
            continue
        if needle and not any(
            needle in value.casefold()
            for value in (record["prompt_preview"] or "", *record["matched_rules"])
        ):
            continue
        results.append(record)

    # Preserve the database's newest-first order for tied scores.
    if order == "Oldest First":
        results.reverse()
    elif order in ("Highest Risk", "Lowest Risk"):
        results.sort(key=lambda row: row["risk_score"], reverse=order == "Highest Risk")
    return results


def _as_text(value: str) -> str:
    # CSV quoting alone doesn't keep spreadsheet apps from evaluating formulas.
    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def export_csv(records: list[ScanRecord]) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("id", "scanned_at", "classification", "risk_score", "matched_rules", "prompt_preview"))
    for row in records:
        writer.writerow((
            row["id"], row["scanned_at"], row["classification"], row["risk_score"],
            _as_text(", ".join(row["matched_rules"])), _as_text(row["prompt_preview"] or ""),
        ))
    return output.getvalue().encode("utf-8-sig")
