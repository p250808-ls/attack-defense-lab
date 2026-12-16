"""u06 的細節測試（AI 維護）：補規格沒直接打到的角落，確保涵蓋率與變異測試。只打防護版。"""
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.fake_data import FAKE_CARE_ACCOUNTS
from app.units.u06_timing_user_enum import attack, protected
from tests.lab_server import serve

AT_TEN = datetime(2026, 12, 16, 10, 0, 0)
CANDIDATES = ["照服員 A", "照服員 B", "甲據點督導", "乙據點督導", "王大明（假）", "李小華（假）"]
REAL = list(FAKE_CARE_ACCOUNTS)


def fresh():
    return protected.create_app(clock=lambda: AT_TEN, iterations=1000)


# ── 防護版 ──

def test_每個帳號的鹽都是16位元組():
    # 鹽的長度是資安強度，釘住實際值（16 位元組）：改短了這裡要變紅
    app = fresh()
    assert all(len(salt) == 16 for salt in app.state.salts.values())


def test_每個帳號的登入代號都是22字():
    # 登入代號的長度是資安強度，釘住實際值（token_urlsafe(16) → 22 字）：改短了這裡要變紅
    app = fresh()
    assert all(len(token) == 22 for token in app.state.tokens.values())


def test_whoami_路由_有代號查得到帳號_沒代號要先登入():
    app = fresh()
    client = TestClient(app)
    reply = client.post("/login", json={"帳號": "照服員 A", "密碼": FAKE_CARE_ACCOUNTS["照服員 A"]["密碼"]})
    assert reply.status_code == 200
    token = reply.json()["登入代號"]
    assert client.get("/whoami", headers={"X-Lab-Token": token}).json() == {"帳號": "照服員 A"}
    nobody = client.get("/whoami")
    assert nobody.status_code == 401
    assert nobody.json() == {"訊息": "請先登入"}


def test_http_路由用連線位址計算失敗次數():
    app = fresh()
    client = TestClient(app, client=("198.51.100.23", 54321))
    for _ in range(10):
        client.post("/login", json={"帳號": "王大明（假）", "密碼": "x"})
    assert "198.51.100.23" in app.state.guard.blocked_until
    assert app.state.guard.blocked_until["198.51.100.23"] == AT_TEN + protected.BLOCK


def test_同一個位址同一天只寄一封告警():
    app = fresh()
    for _ in range(10):  # 第一次被擋下，寄 1 封
        protected.attempt_login(app.state, "王大明（假）", "x", "198.51.100.23", AT_TEN)
    later = AT_TEN + timedelta(minutes=16)  # 過了擋下的 15 分鐘
    for _ in range(10):  # 同一天、同一位址再被擋一次
        protected.attempt_login(app.state, "王大明（假）", "x", "198.51.100.23", later)
    assert len(app.state.outbox) == 1  # 同一位址一天只寄一封


def test_過了午夜告警次數重算():
    app = fresh()
    app.state.guard.alerted = {"198.51.100.23"}
    app.state.guard.day = AT_TEN.date()
    protected.attempt_login(app.state, "照服員 A", FAKE_CARE_ACCOUNTS["照服員 A"]["密碼"],
                            "203.0.113.10", datetime(2026, 12, 17, 10, 0, 0))
    assert app.state.guard.alerted == set()  # 換一天，先前寄過的紀錄清掉


def test_正確密碼登入成功_不會清掉先前的失敗次數():
    app = fresh()
    app.state.guard.wrongs["203.0.113.10"] = [AT_TEN] * 3
    code, payload = protected.attempt_login(
        app.state, "照服員 A", FAKE_CARE_ACCOUNTS["照服員 A"]["密碼"], "203.0.113.10", AT_TEN)
    assert code == 200
    assert protected.whoami(app.state, payload["登入代號"]) == "照服員 A"
    assert len(app.state.guard.wrongs["203.0.113.10"]) == 3  # 成功不清掉失敗次數


# ── 攻擊腳本 ──

def test_開頭有法律提醒():
    assert "妨害電腦使用罪" in Path("app/units/u06_timing_user_enum/attack.py").read_text(encoding="utf-8")


def test_report_兩種登入():
    lines = attack.report(CANDIDATES, REAL)
    assert lines[0].startswith("💥 會洩漏的登入")
    assert lines[1].startswith("🛡️ 固定時間的登入")


def test_會洩漏的登入回報有沒有算雜湊():
    ask = attack.leaky_oracle(REAL)
    assert ask("照服員 A", "x") == 1.0
    assert ask("王大明（假）", "x") == 0.0


def test_固定時間的登入一律回報有算():
    ask = attack.consttime_oracle(REAL)
    assert ask("照服員 A", "x") == 1.0
    assert ask("王大明（假）", "x") == 1.0


def test_試出存在的帳號_固定時間就分不出():
    found, queries = attack.enumerate_accounts(attack.leaky_oracle(REAL), CANDIDATES)
    assert found == REAL
    assert queries == len(CANDIDATES)
    none, q2 = attack.enumerate_accounts(attack.consttime_oracle(REAL), CANDIDATES)
    assert none is None
    assert q2 == len(CANDIDATES)


def test_main_打防護版會被速率限制擋下():
    out = []
    with serve(fresh()) as url:
        code = attack.main(["--target", url], out=out.append)
    assert code == 0
    assert any("試到第 10 次就被擋下" in line for line in out)


def test_沒有速率限制時試好試滿都不被擋():
    """漏洞版沒有速率限制：rate_limit_probe 會送滿 MAX_SENDS 次都不被擋。用假的回應物件模擬，不連任何網路。"""
    class Reply:
        status_code = 401

        def json(self):
            return {"訊息": protected.WRONG_LOGIN}

    class Client:
        def __init__(self):
            self.sent = 0

        def post(self, *args, **kwargs):
            self.sent += 1
            return Reply()

    client = Client()
    assert "都沒被擋下" in attack.rate_limit_probe(client)
    assert client.sent == attack.MAX_SENDS


def test_main_沒給目標會被_argparse_擋下():
    with pytest.raises(SystemExit):
        attack.main([])


def test_main_拒絕連非本機():
    out = []
    assert attack.main(["--target", "http://example.com"], out=out.append) == 2
    assert any("拒絕執行" in line for line in out)


def test_main_連不上回報():
    out = []
    assert attack.main(["--target", "http://127.0.0.1:59999"], out=out.append) == 3
    assert any("連不上" in line for line in out)
