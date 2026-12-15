"""Веб-приложение. Запускать одним процессом, чтобы работал один планировщик."""
import asyncio
import base64
import binascii
import json
import logging
import math
import os
import re
import secrets
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import asdict
from uuid import uuid4

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from cryptography.fernet import InvalidToken
from repository import (BASE, group, save, log, now, password_hash, observations, record,
                        backups, backup, unpack, restore)
from ecology import rules, make_file, inventory, archive_due, metrics, sample_files
from probe import Probe, measure, summarize
from stores import connection

lock = threading.RLock()
sessions = {}
roles = ("Администратор", "Специалист", "Владелец", "Аудитор")
labels = {"disk-demo": "Диск · стенд", "s3-demo": "S3 · стенд",
          "disk": "Яндекс Диск", "s3": "Yandex Object Storage"}
ADMIN, EXPERT, OWNER, AUDITOR = roles


def integer(value, low, high):
    result = int(value)
    if not low <= result <= high:
        raise ValueError(f"Допустимый диапазон от {low} до {high}")
    return result


def perform(data, actor):
    target = data["target"]
    if target not in labels:
        raise ValueError("Укажите источник")
    size = integer(data["size"], 1, 1048576)
    fault = data.get("fault") or None
    if fault not in (None, "write", "read", "integrity", "cleanup"):
        raise ValueError("Неизвестный сценарий")
    try:
        with connection(target, fault) as store:
            result = measure(store, os.urandom(size))
    except KeyError:
        raise ValueError("Нет подключения. Задайте ключи сервиса в окружении и перезапустите сервер.")
    with lock:
        record(dict(target=target, size=size, sample=asdict(result), calls=store.calls, fault=fault))
        log(actor, "Проверка", labels[target] + " · " + result.outcome)
    return "Проба завершена" if result.outcome == "ok" else "Проба выявила сбой"


def maintenance():
    while True:
        try:
            with lock:
                archive_due()
                jobs = group("jobs")
            for target, job in jobs.items():
                if time.time() >= job["next"]:
                    with lock:
                        if group("jobs").get(target) != job:
                            continue
                        job["next"] = time.time() + job["interval"]
                        save("jobs", target, job)
                    try:
                        perform(job, "Планировщик")
                    except Exception:
                        with lock:
                            log("Планировщик", "Ошибка запуска", labels[target])
        except Exception:
            logging.exception("Ошибка фоновой обработки")
        time.sleep(10)


@asynccontextmanager
async def lifespan(app):
    threading.Thread(target=maintenance, daemon=True).start()
    yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/")
def index():
    return FileResponse(BASE / "index.html", headers={"Cache-Control": "no-store"})


def grant(user, *allowed):
    if user["role"] not in allowed:
        raise HTTPException(403, "Недостаточно прав для операции")


def visible(user):
    return {k: v for k, v in group("files").items()
            if user["role"] != OWNER or v["owner"] == user["name"]}


def history(actor):
    files = visible(actor)
    result = metrics(files, rules())
    history_id = actor["name"] if actor["role"] == OWNER else "all"
    values = group("plots").get(history_id, [])
    current = [result["index"], result["size"]]
    if not values or values[-1][1:] != current:
        values = (values + [[now()] + current])[-60:]
        save("plots", history_id, values)
    return result, values


def state(user):
    data = visible(user)
    score, trend = history(user)
    copies = {k for k, flags in score["flags"].items() if "duplicate" in flags}
    score["projected"] = (metrics({k: f for k, f in data.items() if k not in copies}, rules())["index"]
                          if copies else score["index"])
    users = group("users")
    rows = sorted(observations().values(), key=lambda row: row["sample"]["started_utc"], reverse=True)
    stats = {}
    for target in labels:
        series = [Probe(**row["sample"]) for row in rows if row["target"] == target]
        stats[target] = summarize(series)
    return dict(user=user, roles=roles, targets=labels, score=score, trend=trend, stats=stats,
                users={k: v["role"] for k, v in users.items()} if user["role"] == ADMIN else {},
                userCount=len(users), jobs=group("jobs"), rules=rules(), rows=rows,
                audit=sorted(group("audit").values(), key=lambda r: r["time"], reverse=True)
                if user["role"] in (ADMIN, AUDITOR) else [],
                backups=backups() if user["role"] == ADMIN else [],
                files=[dict(id=k, **{a: b for a, b in v.items() if a != "content"}) for k, v in data.items()],
                author=os.getenv("AUTHOR_NAME", "Малинин Илья"), contact=os.getenv("AUTHOR_CONTACT", ""),
                start=os.getenv("PROJECT_START", "15.12.2026"), end=os.getenv("PROJECT_END", "15.12.2026 (стендовая версия)"))


def register(data):
    users = group("users")
    name = data["name"].strip()
    if not re.fullmatch(r"[а-яА-ЯёЁa-zA-Z0-9._-]{3,48}", name):
        raise ValueError("Логин должен содержать от 3 до 48 букв, цифр или знаков . _ -")
    if name.casefold() == "demo":
        raise ValueError("Это имя зарезервировано для учебного каталога")
    if name in users or not 10 <= len(data["password"]) <= 200:
        raise ValueError("Логин занят или пароль короче 10 либо длиннее 200 символов")
    role = OWNER if users else ADMIN
    save("users", name, dict(role=role, password=password_hash(data["password"])))
    log(name, "Регистрация", role)


def manage(user, action, data):
    actor = user["name"]
    ident = data.get("id")
    if action == "role":
        grant(user, ADMIN)
        other = group("users")[ident]
        if data["role"] not in roles or ident == actor:
            raise ValueError("Выберите другого пользователя и допустимую роль")
        other["role"] = data["role"]
        save("users", ident, other)
        log(actor, "Смена роли", ident + " → " + data["role"])
    elif action == "schedule":
        grant(user, ADMIN)
        target = data["target"]
        if target not in labels:
            raise ValueError("Нет такого источника")
        interval = integer(data["interval"], 0, 86400)
        if 0 < interval < 60:
            raise ValueError("Минимальный период — 60 секунд")
        job = dict(target=target, size=integer(data["size"], 1, 1048576), interval=interval, next=time.time())
        save("jobs", target, job if interval else None)
        log(actor, "Период опроса", f"{target} · {interval} с")
    elif action in ("full", "inc", "verify", "restore"):
        grant(user, ADMIN)
        if action in ("full", "inc"):
            result = "Создана и проверена копия " + backup(action == "inc")
        elif action == "verify":
            if ident not in backups():
                raise ValueError("Копия не найдена")
            result = f"SHA-256 совпал. Записей в снимке — {len(unpack(ident))}"
        else:
            if data.get("confirm") is not True:
                raise ValueError("Подтвердите восстановление")
            result = f"Восстановлено и проверено записей — {restore(ident)}"
        log(actor, "Резервирование", result)
        return result
    elif action == "rules":
        grant(user, ADMIN, EXPERT)
        policy = rules()
        for key in ("price", "energy", "budget"):
            value = float(data[key])
            if not math.isfinite(value) or value < 0 or value > 1000000 or (key == "budget" and not value):
                raise ValueError("Проверьте тариф, коэффициент энергии и лимит объёма")
            policy[key] = value
        policy["dark"] = integer(data["dark"], 1, 36500)
        for key in policy["retention"]:
            policy["retention"][key] = integer(data[key], 1, 36500)
        save("rules", "current", policy)
        log(actor, "Изменение нормативов", json.dumps(policy, ensure_ascii=False))
        archive_due()
    elif action == "demo":
        grant(user, ADMIN)
        if group("files") or observations():
            raise ValueError("Демонстрационные данные загружаются в пустой каталог и журнал проб")
        sample_files()
        for series in json.loads((BASE / "measurements.json").read_bytes()):
            for row in series["samples"]:
                record(dict(target=series["target"], size=series["size"], sample=row, source="experiment"))
        log(actor, "Импорт учебного набора", "5 файлов и 240 проб")
    elif action == "inventory":
        grant(user, ADMIN, EXPERT)
        count = inventory(actor)
        archive_due()
        return f"Добавлено файлов из inbox — {count}"
    elif action == "add":
        grant(user, ADMIN, EXPERT, OWNER)
        raw = base64.b64decode(data["content"], validate=True)
        item = make_file(data["name"], raw, actor, data["category"], data["department"][:80].strip())
        save("files", uuid4().hex, item)
        log(actor, "Загрузка", item["name"])
    elif action in ("edit", "archive", "request", "delete", "download", "confirm-copy"):
        file = visible(user)[ident]
        if action == "download":
            grant(user, OWNER, ADMIN, EXPERT)
            file["accessed"] = now()
            save("files", ident, file)
            log(actor, "Скачивание", file["name"])
            return {"content": file["content"], "name": file["name"]}
        if action == "edit":
            grant(user, OWNER, ADMIN, EXPERT)
            if data["category"] not in rules()["retention"]:
                raise ValueError("Некорректная категория")
            file.update(category=data["category"], department=data["department"][:80].strip(), modified=now())
        elif action == "request":
            grant(user, OWNER, EXPERT)
            if data["request"] not in ("Архив", "Удаление"):
                raise ValueError("Некорректный запрос")
            file["request"] = data["request"]
        elif action == "confirm-copy":
            grant(user, ADMIN, EXPERT)
            if "duplicate" not in metrics(group("files"), rules())["flags"][ident]:
                raise ValueError("Дубликат не подтверждён хешем")
            file["verified_copy"] = True
        elif action == "archive":
            grant(user, ADMIN)
            file.update(archived=not file["archived"], request="")
        else:
            grant(user, ADMIN)
            if data.get("confirm") is not True:
                raise ValueError("Требуется подтверждение удаления")
            backup()
        save("files", ident, None if action == "delete" else file)
        label = {"edit": "Изменение метаданных", "request": "Заявка на обработку",
                 "archive": "Смена архивного статуса", "delete": "Удаление с копией",
                 "confirm-copy": "Подтверждение дубликата"}[action]
        log(actor, label, file["name"] + " · " + ident[:8])
    else:
        raise HTTPException(404, "Операция не найдена")
    return "Изменения сохранены"


def dispatch(action, token, data):
    with lock:
        if action == "register":
            register(data)
        if action in ("login", "register"):
            name = data["name"].strip()
            account = group("users").get(name)
            if not account or not secrets.compare_digest(
                    account["password"], password_hash(data["password"], account["password"].split(".")[0])):
                raise HTTPException(401, "Проверьте логин и пароль")
            token = secrets.token_urlsafe(32)
            sessions[token] = (name, time.time() + 8 * 3600)
            log(name, "Вход")
            response = JSONResponse({"ok": True})
            response.set_cookie("sid", token, httponly=True, samesite="strict", max_age=28800,
                                secure=os.getenv("HTTPS_ONLY") == "1")
            return response
        name, expiry = sessions.get(token, ("", 0))
        if time.time() >= expiry:
            sessions.pop(token, None)
            raise HTTPException(401, "Войдите в систему")
        user = dict(name=name, role=group("users")[name]["role"])
        if action == "logout":
            sessions.pop(token, None)
            log(name, "Выход")
            return {"ok": True}
        if action == "state":
            return state(user)
        if action != "probe":
            result = manage(user, action, data)
            return result if isinstance(result, dict) else {"message": result}
        grant(user, ADMIN, EXPERT)
    return {"message": perform(data, name)}


@app.post("/api/{action}")
async def api(action: str, request: Request):
    if request.headers.get("x-monitor") != "1":
        raise HTTPException(403, "Запрос отклонён")
    try:
        if int(request.headers.get("content-length", 0)) > 15 * 1024**2:
            raise ValueError("Файл слишком большой")
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError("Проверьте формат запроса")
        return await asyncio.to_thread(dispatch, action, request.cookies.get("sid"), data)
    except HTTPException:
        raise
    except (InvalidToken, binascii.Error):
        raise HTTPException(400, "Проверьте целостность данных и ключ шифрования")
    except (KeyError, TypeError, AttributeError):
        raise HTTPException(400, "Запись отсутствует или параметры переданы неверно")
    except ValueError as exc:
        raise HTTPException(400, str(exc)[:180])
    except Exception:
        logging.exception("Ошибка операции %s", action)
        raise HTTPException(503, "Не удалось выполнить операцию. Проверьте подключение и свободное место.")
