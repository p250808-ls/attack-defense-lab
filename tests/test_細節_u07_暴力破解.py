"""u07 的細節測試（AI 維護）：補規格沒直接打到的角落，確保涵蓋率與變異測試。只打防護版。

資安強度的數字（至少 16 字、迭代 600000 次）在這裡用斷言釘死，改小了就變紅；不加 pragma。
"""
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_COMMON_PASSWORDS, FAKE_LEAKED_CREDENTIALS
from app.units.u07_brute_force import attack, protected
from tests.lab_server import serve

AT_TEN = datetime(2026, 12, 16, 10, 0, 0)
CANDIDATES = ["照服員 A", "照服員 B", "甲據點督導", "乙據點督導", "王大明（假）", "李小華（假）"]
REAL = list(FAKE_CARE_ACCOUNTS)
GUESSABLE = {name: FAKE_CARE_ACCOUNTS[name]["密碼"] for name in REAL}


def fresh(passwords=None):
    return protected.create_app(clock=lambda: AT_TEN, iterations=1000, passwords=passwords)


# ── 資安強度的數字（釘死，不加 pragma）──

def test_密碼長度門檻釘在16字():
    # 至少 16 字是資安強度；改小了這裡要變紅
    assert protected.MIN_PASSWORD_LENGTH == 16


def test_正式迭代次數釘在60萬次():
    # pbkdf2 迭代 600000 次（OWASP 建議值）是資安強度；改小了這裡要變紅
    assert protected.ITERATIONS == 600000


def test_沒有特別傳入時用正式迭代次數():
    app = protected.create_app(clock=lambda: AT_TEN)
    assert app.state.iterations == 600000


# ── 強密碼 ──

def test_強密碼至少16字不照規則不在外洩清單():
    leaked = {cred["密碼"] for cred in FAKE_LEAKED_CREDENTIALS}
    for _ in range(50):  # 多產幾次，確認每次都達標（隨機）
        for pw in protected.new_strong_passwords().values():
            assert len(pw) >= protected.MIN_PASSWORD_LENGTH
            assert len(pw) == 22  # token_urlsafe(16) 固定 22 字，釘住這個熵（16 位元組）
            assert not pw.startswith(protected.RULE_PREFIX)
            assert pw not in leaked
            assert pw not in FAKE_COMMON_PASSWORDS


def test_每個帳號的鹽都是16位元組():
    # 鹽的長度是資安強度，釘住實際值（16 位元組）
    assert all(len(salt) == 16 for salt in fresh().state.salts.values())


def test_每個帳號的登入代號都是22字():
    # 登入代號長度是資安強度（token_urlsafe(16) → 22 字）
    assert all(len(token) == 22 for token in fresh().state.tokens.values())


def test_系統只存雜湊不留明文():
    pw = protected.new_strong_passwords()
    app = fresh(passwords=pw)
    blob = repr(app.state.__dict__).encode()
    for one in pw.values():  # 明文不應該出現在 state 裡
        assert one.encode() not in blob


# ── 密碼政策的通過路徑 ──

def test_夠長又不照規則又不在外洩清單的密碼通過():
    assert protected.password_rejection("Zq9mK3pQ7Wx2LRt8V") is None


# ── 督導關係 ──

def test_督導管誰照服員自己誰也管不了():
    assert "照服員 A" in protected.managed_caregivers("甲據點督導")
    assert protected.managed_caregivers("照服員 A") == ()
    assert protected.managed_caregivers("查無此人的帳號") == ()  # 不存在的帳號回空的、不會爆掉


# ── HTTP 路由 ──

def test_login_路由_正確密碼登入成功_whoami查得到():
    pw = protected.new_strong_passwords()
    client = TestClient(fresh(passwords=pw))
    reply = client.post("/login", json={"帳號": "照服員 A", "密碼": pw["照服員 A"]})
    assert reply.status_code == 200
    token = reply.json()["登入代號"]
    assert client.get("/whoami", headers={"X-Lab-Token": token}).json() == {"帳號": "照服員 A"}
    nobody = client.get("/whoami")
    assert nobody.status_code == 401
    assert nobody.json() == {"訊息": "請先登入"}


def test_login_路由_用連線位址算帳號失敗次數():
    app = fresh()
    client = TestClient(app, client=("198.51.100.23", 54321))
    for _ in range(protected.THRESHOLD):
        client.post("/login", json={"帳號": "照服員 A", "密碼": "x"})
    assert protected.account_locked(app.state, "照服員 A", AT_TEN)


# ── 位址限制的邊界（u06 的位址封鎖，u07 一起守住）──

def test_位址封鎖到期的那一刻就放行():
    state = fresh().state
    src = "203.0.113.50"
    state.guard.source_blocked_until[src] = AT_TEN + protected.BLOCK
    assert protected.source_blocked(state, src, AT_TEN) is True                       # 還沒到期：擋
    assert protected.source_blocked(state, src, AT_TEN + protected.BLOCK) is False     # 到期那一刻：放行


def test_記位址失敗_剛好落在視窗邊界的那筆不算():
    state = fresh().state
    src = "203.0.113.51"
    inside = [AT_TEN - protected.WINDOW + timedelta(seconds=1)] * (protected.THRESHOLD - 2)
    state.guard.source_wrongs[src] = [AT_TEN - protected.WINDOW, *inside]  # 多塞一筆剛好在視窗邊界
    # 邊界那筆被排除 → 這次失敗後視窗內只有 THRESHOLD-1 筆 → 還不到門檻、不封鎖
    assert protected.record_source_wrong(state, src, AT_TEN) is False


def test_記位址失敗_到門檻就封鎖到now加BLOCK():
    state = fresh().state
    src = "203.0.113.52"
    state.guard.source_wrongs[src] = [AT_TEN] * (protected.THRESHOLD - 1)
    assert protected.record_source_wrong(state, src, AT_TEN) is True                   # 第 THRESHOLD 次 → 擋
    assert protected.source_blocked(state, src, AT_TEN) is True                        # 之後這位址被封鎖
    assert state.guard.source_blocked_until[src] == AT_TEN + protected.BLOCK           # 封到 now+BLOCK


def test_unlock_路由_督導解自己管的照服員():
    app = fresh()
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    reply = TestClient(app).post("/unlock", json={"督導": "甲據點督導", "帳號": "照服員 A"})
    assert reply.status_code == 200
    assert reply.json() == {"訊息": "已解鎖"}  # 回應鍵和內容都釘住
    assert not protected.account_locked(app.state, "照服員 A", AT_TEN)


def test_unlock_路由_越權被擋():
    app = fresh()
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    reply = TestClient(app).post("/unlock", json={"督導": "乙據點督導", "帳號": "照服員 A"})
    assert reply.status_code == 403
    assert reply.json() == {"訊息": protected.NO_PERMISSION}


# ── 告警的角落 ──

def test_發滿6封就不再發():
    app = fresh()
    app.state.guard.day = AT_TEN.date()
    app.state.guard.alerts_today = protected.ALERT_DAILY_MAX
    for i in range(protected.ALERT_COUNT):
        protected.lock_account(app.state, f"帳號{i}", AT_TEN)
    assert app.state.guard.alerts_today == protected.ALERT_DAILY_MAX
    assert app.state.outbox == []


def test_過了午夜告警次數重算():
    app = fresh()
    app.state.guard.day = AT_TEN.date()
    app.state.guard.alerts_today = protected.ALERT_DAILY_MAX
    app.state.guard.roll(AT_TEN + timedelta(days=1))
    assert app.state.guard.alerts_today == 0
    assert app.state.guard.last_alert is None


# ── 攻擊腳本 ──

def test_開頭有法律提醒():
    assert "妨害電腦使用罪" in Path("app/units/u07_brute_force/attack.py").read_text(encoding="utf-8")


def test_report_兩種登入():
    lines = attack.report(CANDIDATES, GUESSABLE, protected_dictionary())
    assert lines[0].startswith("💥 可猜的密碼")
    assert lines[1].startswith("🛡️ 強密碼")


def protected_dictionary():
    from app.fake_data import FAKE_PASSWORD_DICTIONARY
    return FAKE_PASSWORD_DICTIONARY


def test_漏洞版行為的登入替身密碼對就ok():
    ask = attack.guessable_no_limit(GUESSABLE)
    assert ask("照服員 A", GUESSABLE["照服員 A"]) == "ok"
    assert ask("照服員 A", "x") == "wrong"


def test_防護版行為的登入替身試到上限就鎖():
    ask = attack.strong_with_lock({}, limit=3)
    assert ask("照服員 A", "x") == "wrong"
    assert ask("照服員 A", "x") == "wrong"
    assert ask("照服員 A", "x") == "locked"  # 第 3 次到上限
    assert ask("照服員 A", "x") == "locked"  # 已鎖
    # 強密碼不在字典裡，就算沒鎖也猜不中
    pw = protected.new_strong_passwords()
    ask2 = attack.strong_with_lock(pw)
    assert ask2("照服員 B", pw["照服員 B"]) == "ok"


def test_防護版替身_鎖定後連正確密碼都回locked():
    # 鎖了就要擋下「所有」嘗試（用帳號本身算、不是別的鍵），連密碼對也不放行
    ask = attack.strong_with_lock({"照服員 A": "right"}, limit=2)
    assert ask("照服員 A", "x") == "wrong"
    assert ask("照服員 A", "x") == "locked"   # 第 2 次到上限
    assert ask("照服員 A", "right") == "locked"  # 已鎖：密碼對也回 locked


def test_防護版替身_沒失敗過不會一來就鎖():
    # 沒失敗紀錄時失敗數要當 0（不是 1），上限 1 也要能先成功登入
    ask = attack.strong_with_lock({"照服員 A": "right"}, limit=1)
    assert ask("照服員 A", "right") == "ok"


def test_撞庫與噴灑的替身():
    assert attack.credential_stuffing(attack.strong_with_lock({}), FAKE_LEAKED_CREDENTIALS) == 0
    hits = attack.credential_stuffing(attack.guessable_no_limit(GUESSABLE),
                                      [{"帳號": "照服員 A", "密碼": GUESSABLE["照服員 A"]}])
    assert hits == 1
    # 噴灑要把「每個帳號名」各丟給替身：只有密碼對上那個帳號的才會 ok
    ask = attack.guessable_no_limit({"照服員 A": "password"})
    assert attack.password_spray(ask, ["照服員 A", "照服員 B"], "password") == ["ok", "wrong"]


def test_字典攻擊_被鎖就停不會把字典試完():
    calls = []

    def ask(name, pw):
        calls.append(pw)
        return "locked" if len(calls) >= 2 else "wrong"

    assert attack.dictionary_attack(ask, ["照服員 A"], ["p1", "p2", "p3", "p4"]) == []
    assert len(calls) == 2  # 第 2 次就被鎖 → 停，不會繼續試 p3、p4


def test_dictionary_attack_http_猜中與鎖下與沒上限():
    class Reply:
        def __init__(self, code, msg=None):
            self.status_code = code
            self._msg = msg

        def json(self):
            return {"訊息": self._msg}

    class Client:
        def __init__(self, reply):
            self.reply = reply

        def post(self, *a, **k):
            return self.reply

    # 用開頭的記號區分三種結果（「也沒被擋下」裡也含「被擋下」，不能只比子字串）
    assert attack.dictionary_attack_http(Client(Reply(200)), "照服員 A").startswith("💥 硬猜密碼：試到第 1 個")
    assert attack.dictionary_attack_http(Client(Reply(423, protected.LOCKED_ACCOUNT)), "照服員 A").startswith("🛡️")
    assert attack.dictionary_attack_http(Client(Reply(429, protected.BLOCKED_SOURCE)), "照服員 A").startswith("🛡️")
    # 一直回 401（不是 423/429）→ 整本字典試完也沒被擋下
    assert "都試完也沒被擋下" in attack.dictionary_attack_http(Client(Reply(401, protected.WRONG_LOGIN)), "照服員 A")


def test_dictionary_attack_http_真的送出帳號和密碼兩個欄位():
    # 用會檢查欄位名的替身：帳號、密碼兩個鍵都要正確送出，才可能猜中；鍵送錯就永遠登不進去
    from app.fake_data import FAKE_PASSWORD_DICTIONARY

    class Reply:
        def __init__(self, code):
            self.status_code = code

    class KeyCheckClient:
        def post(self, path, json):
            ok = json.get("帳號") == "照服員 A" and json.get("密碼") == FAKE_PASSWORD_DICTIONARY[0]
            return Reply(200 if ok else 401)

    assert "猜中" in attack.dictionary_attack_http(KeyCheckClient(), "照服員 A")


def test_main_打防護版硬猜會被擋下():
    out = []
    with serve(fresh()) as url:
        code = attack.main(["--target", url], out=out.append)
    assert code == 0
    assert any("被擋下" in line for line in out)


def test_main_硬猜的是設定的目標帳號(monkeypatch):
    seen = {}

    def fake(client, account):
        seen["account"] = account
        return "🛡️ 被擋下（測試替身）"

    monkeypatch.setattr(attack, "dictionary_attack_http", fake)
    with serve(fresh()) as url:
        attack.main(["--target", url], out=lambda _line: None)
    assert seen["account"] == attack.TARGET_ACCOUNT  # main 一定要拿 TARGET_ACCOUNT 去打


def test_main_沒給目標會被argparse擋下():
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
