"""Контрольный эксперимент. Искусственные сбои не являются замерами облака."""
from dataclasses import asdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from probe import StorageError, measure, summarize


class LocalStore:
    def __init__(self, base: Path, fault=None):
        self.base = base
        self.fault = fault

    def put(self, key, data):
        if self.fault == "write":
            raise StorageError("simulated_write_failure")
        (self.base / key).write_bytes(data)

    def get(self, key):
        if self.fault == "read":
            raise StorageError("simulated_read_failure")
        data = (self.base / key).read_bytes()
        return data[:-1] if self.fault == "integrity" else data

    def delete(self, key):
        if self.fault == "cleanup":
            raise StorageError("simulated_cleanup_failure")
        (self.base / key).unlink(missing_ok=True)


def main():
    scenarios = [None] * 16 + ["write", "read", "integrity", "cleanup"]
    payload = b"data-ecology-monitoring:" * 4096
    with TemporaryDirectory(prefix="kr-ed-") as directory:
        rows = [measure(LocalStore(Path(directory), fault), payload) for fault in scenarios]
    report = {
        "mode": "local_fault_injection",
        "payload_bytes": len(payload),
        "summary": summarize(rows),
        "observations": [{"scenario": fault or "normal", **asdict(row)}
                         for fault, row in zip(scenarios, rows)],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
