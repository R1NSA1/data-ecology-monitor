"""Пересчёт сводок сохранённого локального опыта без сетевых запросов."""
import json
from math import isfinite
from pathlib import Path
from probe import Probe, summarize


FAULTS = {
    9: ("unavailable", "write", "HttpError", None),
    19: ("unavailable", "read", "HttpError", None),
    29: ("corrupt", "integrity", "sha256_mismatch", None),
    39: ("ok", None, None, "HttpError"),
}


def verify(groups):
    remaining = {(target, size) for target in ("disk-demo", "s3-demo")
                 for size in (4096, 65536, 1048576)}
    seen = set()
    results = []
    for group in groups:
        target, size = group["target"], group["size"]
        label = f"{target}, {size} байт"
        if (target, size) not in remaining:
            raise ValueError(f"{label} — повторная или неизвестная серия")
        remaining.remove((target, size))
        rows = [Probe(**sample) for sample in group["samples"]]
        if len(rows) != 40:
            raise ValueError(f"{label} — получено {len(rows)} проб вместо 40")
        for number, row in enumerate(rows, 1):
            context = f"{label}, проба {number}"
            if not row.object_key or row.object_key in seen:
                raise ValueError(f"{context} — пустое или повторное имя объекта")
            seen.add(row.object_key)
            actual = (row.outcome, row.failed_stage, row.error_type, row.cleanup_error)
            if actual != FAULTS.get(number, ("ok", None, None, None)):
                raise ValueError(f"{context} — результат расходится со сценарием отказов")
            if not isfinite(row.elapsed_ms) or row.elapsed_ms < 0:
                raise ValueError(f"{context} — некорректная длительность")

        # У Диска запись и чтение требуют запроса ссылки. Очистка выполняется всегда.
        requests_per_operation = 2 if target == "disk-demo" else 1
        reads = sum(row.failed_stage != "write" for row in rows)
        calls = (len(rows) + reads) * requests_per_operation + len(rows)
        if group["calls"] != calls:
            raise ValueError(f"{label} — ожидалось {calls} HTTP-запросов")
        stats = summarize(rows)
        for field, value in stats.items():
            if group["summary"][field] != value:
                raise ValueError(f"{label} — не совпадает поле {field}")
        results.append((target, size, calls, stats))
    if remaining:
        raise ValueError(f"Отсутствуют серии {sorted(remaining)}")
    return results


def main():
    path = Path(__file__).with_name("measurements.json")
    try:
        results = verify(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, KeyError, OverflowError) as error:
        raise SystemExit(f"Ошибка проверки {path.name} — {error}") from None
    print("Маршрут       Байт  HTTP   Успех   p50, мс   p95, мс   95% интервал Уилсона")
    for target, size, calls, stats in results:
        low, high = stats["wilson_95"]
        print(f"{target:10} {size:7} {calls:5} {stats['success_fraction']:7.1%}"
              f" {stats['successful_p50_ms']:9.3f} {stats['successful_p95_ms']:9.3f}"
              f"   {low:.2%} – {high:.2%}")
    successes = sum(stats["successes"] for *_, stats in results)
    total = sum(stats["attempts"] for *_, stats in results)
    print(f"Все сводки совпали. Успешно {successes} из {total} ({successes / total:.1%}).")


if __name__ == "__main__":
    main()
