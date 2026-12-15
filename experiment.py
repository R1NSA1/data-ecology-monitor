"""Воспроизводимый опыт с двумя локальными маршрутами и одной схемой отказов."""
from dataclasses import asdict
import json
from pathlib import Path
from probe import measure, summarize
from stores import connection


def experiment():
    report = []
    for size in (4096, 65536, 1048576):
        for target in ("disk-demo", "s3-demo"):
            rows, calls = [], 0
            for i in range(1, 41):
                fault = {9: "write", 19: "read", 29: "integrity", 39: "cleanup"}.get(i)
                with connection(target, fault) as store:
                    sample = measure(store, bytes([i]) * size)
                    calls += store.calls
                    rows.append(sample)
            report.append(dict(target=target, size=size, calls=calls, summary=summarize(rows),
                               samples=[asdict(row) for row in rows]))
    return report


if __name__ == "__main__":
    result = experiment()
    Path("measurements.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    for group in result:
        print(group["target"], group["size"], group["calls"], group["summary"])
