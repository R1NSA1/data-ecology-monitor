"""Инвентаризация, правила хранения и интегральная оценка."""
from collections import Counter
from copy import deepcopy
import base64
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import re
import zlib
from pathlib import Path
from repository import now, group, save, log, ROOT

DEFAULTS = dict(dark=90, price=2.376, energy=0.01, budget=10,
                retention={"Рабочие": 365, "Копии": 90, "Отчёты": 730})


def rules():
    return group("rules").get("current", deepcopy(DEFAULTS))


def age(stamp):
    return (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds() / 86400


def make_file(name, data, owner, category, department, created=None, modified=None, accessed=None):
    if not name or Path(name).name != name or len(name) > 160 or name in (".", ".."):
        raise ValueError("Укажите имя файла без пути")
    if len(data) > 10 * 1024**2:
        raise ValueError("Размер одного файла ограничен 10 МиБ")
    if category not in rules()["retention"]:
        raise ValueError("Выберите категорию")
    return dict(name=name, owner=owner, department=department, category=category,
                kind=Path(name).suffix.lower()[1:] or "без типа", size=len(data),
                created=created or now(), modified=modified or now(), accessed=accessed or now(),
                sha256=sha256(data).hexdigest(), compressed=len(zlib.compress(data)),
                content=base64.b64encode(data).decode(), archived=False, request="")


def inventory(actor):
    count = 0
    for p in sorted((ROOT / "inbox").iterdir()):
        if not p.is_file() or p.is_symlink() or p.name.startswith("."):
            continue
        info = p.stat()
        if info.st_size > 10 * 1024**2:
            raise ValueError("Файл превышает лимит 10 МиБ: " + p.name)
        def stamp(t):
            return datetime.fromtimestamp(t, timezone.utc).isoformat()
        file = make_file(p.name, p.read_bytes(), p.owner(), "Рабочие", "Импорт",
                         stamp(getattr(info, "st_birthtime", info.st_ctime)),
                         stamp(info.st_mtime), stamp(info.st_atime))
        ident = sha256(("import/" + p.name + file["sha256"]).encode()).hexdigest()
        if ident not in group("files"):
            save("files", ident, file)
            log(actor, "Импорт", p.name)
            count += 1
    return count


def archive_due():
    policy = rules()
    for ident, f in group("files").items():
        if not f["archived"] and age(f["created"]) >= policy["retention"][f["category"]]:
            f["archived"] = True
            save("files", ident, f)
            log("Система", "Архив по сроку", f["name"])


def metrics(files, policy):
    items = sorted(files.items(), key=lambda item: (item[1]["archived"], item[1]["created"], item[0]))
    total = sum(f["size"] for _, f in items)
    seen, groups, sizes, kinds, departments = set(), Counter(), Counter(), Counter(), Counter()
    flags, sums = {}, Counter()
    ages = []
    def family(name):
        return re.sub(r"[-_ ](?:v|версия|rev)\d+(?=\.[^.]+$)", "", name.lower())
    for _, f in items:
        groups[family(f["name"])] += 1
    for ident, f in items:
        size = f["size"]
        days = age(f["created"])
        ages.append(days)
        sizes[f["category"]] += size
        kinds[f["kind"]] += size
        departments[f["department"] or "Не указано"] += size
        invalid = f["modified"] < f["created"] or days < 0 or age(f["accessed"]) < 0
        data = base64.b64decode(f["content"])
        failed = (len(data) != size or sha256(data).hexdigest() != f["sha256"]
                  or (f["kind"] == "pdf" and not data.startswith(b"%PDF-")))
        missing = not all(f[field].strip() for field in ("department", "name", "category", "owner"))
        row = dict(duplicate=f["sha256"] in seen, version=groups[family(f["name"])] > 1,
                   dark=age(f["accessed"]) >= policy["dark"], expired=days >= policy["retention"][f["category"]],
                   copy=f["category"] == "Копии", missing=missing, failed=failed, invalid=invalid)
        seen.add(f["sha256"])
        flags[ident] = [key for key, value in row.items() if value]
        for key in flags[ident]:
            sums[key] += 1
        if row["duplicate"]:
            sums["excess"] += size
        if row["duplicate"] or row["dark"]:
            sums["at_risk"] += size
        if missing or invalid or failed:
            sums["bad"] += 1
        sums["compressed"] += f["compressed"]
    count = len(items)
    volume = min(1, total / (policy["budget"] * 2**20))
    penalty = (.15 * volume + .35 * sums["excess"] / max(1, total)
               + .25 * sums["dark"] / max(1, count) + .25 * sums["bad"] / max(1, count))
    return dict(index=round(100 * (1 - penalty), 2) if count else None, flags=flags, sums=dict(sums),
                count=count, size=total, categories=dict(sizes), kinds=dict(kinds), departments=dict(departments),
                avg_days=sum(ages) / max(1, count), max_days=max(ages, default=0),
                ratio=total / max(1, sums["compressed"]), cost=total / 2**30 * policy["price"],
                energy=total / 2**30 * policy["energy"], savings=sums["excess"] / 2**30 * policy["price"],
                risk_cost=sums["at_risk"] / 2**30 * policy["price"],
                risk_energy=sums["at_risk"] / 2**30 * policy["energy"])


def sample_files():
    for name, data, category, department, days in [
        ("probe_v1.txt", b"probe cycle\n" * 8192, "Рабочие", "Аналитика", 120),
        ("probe_v2.txt", b"probe cycle 2\n" * 8192, "Рабочие", "Аналитика", 7),
        ("duplicate.txt", b"probe cycle\n" * 8192, "Копии", "Архив", 100),
        ("journal.csv", b"time,status\n" + b"12:00,ok\n" * 1000, "Отчёты", "", 4),
        ("report.pdf", b"invalid sample", "Отчёты", "Контроль", 10)]:
        stamp = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        save("files", sha256(name.encode()).hexdigest(),
             make_file(name, data, "demo", category, department, stamp, stamp, stamp))
    archive_due()
