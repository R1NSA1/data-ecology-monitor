"""Зашифрованные записи каталога, документы наблюдений и цепочки копий."""
import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from cryptography.fernet import Fernet
from sqlalchemy import create_engine, MetaData, Table, Column, String, LargeBinary, select, delete

BASE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("MONITOR_HOME", BASE / "runtime")).resolve()
ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
for sub in ("observations", "backups", "inbox"):
    (ROOT / sub).mkdir(exist_ok=True, mode=0o700)


def now():
    return datetime.now(timezone.utc).isoformat()


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def write(path, data):
    temporary = path.with_suffix("." + uuid4().hex)
    temporary.write_bytes(data)
    temporary.replace(path)


key = ROOT / "private.key"
if not key.exists():
    with open(os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(Fernet.generate_key())
cipher = Fernet(key.read_bytes())
db = create_engine(os.getenv("DATABASE_URL", "sqlite:///" + str(ROOT / "catalog.sqlite")))
meta = MetaData()
records = Table("monitor_records", meta, Column("group_id", String(40), primary_key=True),
                Column("record_id", String(128), primary_key=True), Column("body", LargeBinary, nullable=False))
meta.create_all(db)
mongo = None
if os.getenv("MONGO_URI"):
    from pymongo import MongoClient
    mongo = MongoClient(os.environ["MONGO_URI"], serverSelectionTimeoutMS=4000).ecology.observations
    mongo.database.command("ping")


def encrypt(obj):
    return cipher.encrypt(encode(obj))


def decrypt(raw):
    return json.loads(cipher.decrypt(bytes(raw)))


def group(name):
    with db.connect() as con:
        rows = con.execute(select(records.c.record_id, records.c.body).where(records.c.group_id == name))
        return {ident: decrypt(body) for ident, body in rows}


def save(name, ident, obj, connection=None):
    if connection is None:
        with db.begin() as con:
            return save(name, ident, obj, con)
    condition = (records.c.group_id == name) & (records.c.record_id == ident)
    connection.execute(delete(records).where(condition))
    if obj is not None:
        connection.execute(records.insert().values(group_id=name, record_id=ident, body=encrypt(obj)))


def log(user, action, detail=""):
    save("audit", uuid4().hex, dict(time=now(), user=user, action=action, detail=detail))


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    result = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600000)
    return salt + "." + result.hex()


def observations():
    if mongo is not None:
        return {r["_id"]: decrypt(r["data"]) for r in mongo.find({})}
    return {p.stem: decrypt(p.read_bytes()) for p in (ROOT / "observations").glob("*.dat")}


def record(row, ident=None):
    ident = ident or uuid4().hex
    data = encrypt(row)
    if mongo is not None:
        mongo.replace_one({"_id": ident}, {"_id": ident, "data": data}, upsert=True)
    else:
        write(ROOT / "observations" / (ident + ".dat"), data)


def snapshot():
    return {**{"files/" + k: v for k, v in group("files").items()},
            **{"rules/" + k: v for k, v in group("rules").items()},
            **{"observations/" + k: v for k, v in observations().items()}}


def fingerprint(data):
    return hashlib.sha256(encode(data)).hexdigest()


def backups():
    return [p.stem for p in sorted((ROOT / "backups").glob("*.bak"), reverse=True)]


def unpack(ident):
    chain, seen = [], set()
    while ident:
        if ident in seen or ident not in backups():
            raise ValueError("Цепочка копий неполна")
        seen.add(ident)
        part = decrypt((ROOT / "backups" / (ident + ".bak")).read_bytes())
        if part["id"] != ident:
            raise ValueError("Нарушена последовательность копий")
        chain.append(part)
        ident = part["parent"]
    contents = {}
    for part in reversed(chain):
        for k in part["removed"]:
            contents.pop(k, None)
        contents.update(part["changes"])
        if fingerprint(contents) != part["sha256"]:
            raise ValueError("Контрольная сумма снимка не совпала")
    return contents


def backup(incremental=False):
    available = backups()
    if incremental and not available:
        raise ValueError("Сначала создайте полную копию")
    parent = available[0] if incremental else None
    prior = unpack(parent) if parent else {}
    current = snapshot()
    changes = {k: v for k, v in current.items() if prior.get(k) != v}
    ident = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f") + ("-inc" if parent else "-full")
    part = dict(id=ident, parent=parent, changes=changes, removed=sorted(prior.keys() - current.keys()),
                sha256=fingerprint(current))
    write(ROOT / "backups" / (ident + ".bak"), encrypt(part))
    unpack(ident)
    return ident


def replace_snapshot(contents):
    expected = {k.split("/", 1)[1] for k in contents if k.startswith("observations/")}
    with db.begin() as con:
        con.execute(delete(records).where(records.c.group_id.in_(["files", "rules"])))
        for key, item in contents.items():
            name, ident = key.split("/", 1)
            if name == "observations":
                record(item, ident)
            else:
                save(name, ident, item, con)
        for ident in observations().keys() - expected:
            if mongo is not None:
                mongo.delete_one({"_id": ident})
            else:
                (ROOT / "observations" / (ident + ".dat")).unlink()


def restore(ident):
    if ident not in backups():
        raise ValueError("Выберите копию")
    target = unpack(ident)
    fallback = backup()
    marker = ROOT / "restore.pending"
    write(marker, fallback.encode())
    try:
        replace_snapshot(target)
        if fingerprint(snapshot()) != fingerprint(target):
            raise ValueError("Не удалось подтвердить восстановление")
    except Exception:
        replace_snapshot(unpack(fallback))
        raise
    finally:
        if fingerprint(snapshot()) in (fingerprint(target), fingerprint(unpack(fallback))):
            marker.unlink(missing_ok=True)
    return len(target)


if (ROOT / "restore.pending").exists():
    pending = ROOT / "restore.pending"
    replace_snapshot(unpack(pending.read_text()))
    pending.unlink()
