"""Save scan results to JSON or CSV."""
import csv
import json
from dataclasses import asdict
from .scanner import ScanResult


def to_json(results: list[ScanResult], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(r) for r in results], f, indent=2)


def to_csv(results: list[ScanResult], path: str) -> None:
    fields = ["host", "port", "state", "service", "banner"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for r in results:
            writer.writerow(asdict(r))
