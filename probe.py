"""Независимое от провайдера измерение доступности данных."""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from math import ceil, sqrt
from statistics import median
from time import perf_counter
from typing import Dict, Optional, Protocol
from uuid import uuid4


class Store(Protocol):
    def put(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...


class StorageError(Exception):
    """Ошибка операции, сообщённая адаптером хранилища."""


@dataclass(frozen=True)
class Probe:
    started_utc: str
    object_key: str
    outcome: str
    failed_stage: Optional[str]
    error_type: Optional[str]
    cleanup_error: Optional[str]
    elapsed_ms: float
    stage_ms: Dict[str, float]


def measure(store: Store, payload: bytes) -> Probe:
    """Запись, чтение и SHA-256 без повторов. Очистка учитывается отдельно."""
    if not payload:
        raise ValueError("Контрольный объект должен содержать данные")
    key = "data-ecology-probe-" + uuid4().hex + ".bin"
    stamp = datetime.now(timezone.utc).isoformat()
    wanted = sha256(payload).digest()
    started = perf_counter()
    times = {}

    def time_stage(stage, operation, *args):
        before = perf_counter()
        try:
            return operation(*args)
        finally:
            times[stage] = (perf_counter() - before) * 1000

    outcome, failure, error, cleanup_error = "ok", None, None, None
    stage = "write"
    try:
        time_stage(stage, store.put, key, payload)
        stage = "read"
        received = time_stage(stage, store.get, key)
        stage = "integrity"
        actual = time_stage(stage, lambda data: sha256(data).digest(), received)
        if actual != wanted:
            outcome, failure, error = "corrupt", stage, "sha256_mismatch"
    except (StorageError, OSError) as exc:
        outcome, failure, error = "unavailable", stage, type(exc).__name__
    elapsed = (perf_counter() - started) * 1000
    try:
        # После таймаута записи объект всё равно мог появиться.
        time_stage("cleanup", store.delete, key)
    except (StorageError, OSError) as exc:
        cleanup_error = type(exc).__name__
    return Probe(stamp, key, outcome, failure, error, cleanup_error, elapsed, times)


def summarize(probes) -> dict:
    rows = list(probes)
    stats = Counter(row.outcome for row in rows)
    successful = sorted(row.elapsed_ms for row in rows if row.outcome == "ok")
    total = len(rows)
    ratio, interval = None, None
    if total:
        ratio = len(successful) / total
        z = 1.959963984540054
        denominator = 1 + z * z / total
        center = (ratio + z * z / (2 * total)) / denominator
        half = z * sqrt(ratio * (1 - ratio) / total + z * z / (4 * total ** 2)) / denominator
        interval = [max(0.0, center - half), min(1.0, center + half)]
    return {
        "attempts": total,
        "successes": stats["ok"],
        "unavailable": stats["unavailable"],
        "corrupt": stats["corrupt"],
        "failed_stages": dict(Counter(row.failed_stage for row in rows if row.failed_stage)),
        "cleanup_errors": sum(row.cleanup_error is not None for row in rows),
        "success_fraction": ratio,
        "wilson_95": interval,
        "successful_p50_ms": median(successful) if successful else None,
        "successful_p95_ms": successful[ceil(0.95 * len(successful)) - 1] if successful else None,
    }
