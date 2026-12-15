"""Автономная проверка в одноразовом каталоге. Реальные облачные сервисы не используются."""
import base64
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from http.cookies import SimpleCookie


def check():
    from app import dispatch, HTTPException, OWNER, EXPERT, AUDITOR
    from repository import ROOT, db

    def account(name):
        response = dispatch("register", "", dict(name=name, password=secrets.token_urlsafe(16)))
        return SimpleCookie(response.headers["set-cookie"])["sid"].value

    def call(token, action, **data):
        return dispatch(action, token, data)

    def rejected(token, action, code, **data):
        try:
            call(token, action, **data)
        except HTTPException as error:
            assert error.status_code == code
        else:
            raise AssertionError(action)

    rejected("", "state", 401)
    admin = account("author")
    user = account("reader")
    call(admin, "demo")
    start = call(admin, "state")
    assert start["score"]["index"] == 68.8 and start["score"]["projected"] == 80.93
    assert len(start["files"]) == 5 and len(start["rows"]) == 240
    assert sum(x["successes"] for x in start["stats"].values()) == 222
    print("Учебный каталог — 5 файлов, 222 успешных цикла из 240, индекс 68,80. Прогноз 80,93.")
    view = call(user, "state")
    assert view["user"]["role"] == OWNER and not view["files"]
    rejected(user, "full", 403)
    call(admin, "full")
    call(user, "add", name="marker.txt", department="Аналитика", category="Рабочие",
         content=base64.b64encode(b"control").decode())
    call(admin, "inc")
    inc, full = call(admin, "state")["backups"]
    for ident, count in [(full, 5), (inc, 6)]:
        call(admin, "verify", id=ident)
        call(admin, "restore", id=ident, confirm=True)
        state = call(admin, "state")
        assert len(state["files"]) == count and len(state["rows"]) == 240
        print("SHA-256 совпал. Восстановлено файлов —", count, "и наблюдений — 240.")
    call(admin, "role", id="reader", role=AUDITOR)
    rejected(user, "inventory", 403)
    assert call(user, "state")["audit"]
    call(admin, "role", id="reader", role=EXPERT)
    (ROOT / "inbox" / "scan.csv").write_text("n,value\n1,2\n")
    call(user, "inventory")
    call(user, "inventory")
    assert len(call(admin, "state")["files"]) == 7
    try:
        call(user, "rules", dark="0", budget="32", price="3", energy="0.05")
    except ValueError:
        assert call(user, "state")["rules"]["budget"] == 10
    else:
        raise AssertionError("Ожидался отказ при нулевом сроке")
    for route in ["disk-demo", "s3-demo"]:
        call(user, "probe", target=route, fault="integrity", size=4096)
        assert call(user, "state")["stats"][route]["corrupt"] == 4
    print("Проверены роли, повторный импорт, отказ при неверном сроке и два сбоя целостности.")
    db.dispose()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Повторите без параметра -O")
    for key in ("DATABASE_URL", "MONGO_URI", "YADISK_TOKEN", "S3_ACCESS", "S3_SECRET", "S3_BUCKET"):
        os.environ.pop(key, None)
    with TemporaryDirectory(prefix="monitor-demo-") as directory:
        os.environ["MONITOR_HOME"] = directory
        check()
