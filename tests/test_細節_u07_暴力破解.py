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


def test_帳號鎖定到期的那一刻就放行():
    state = fresh().state
    state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    # 還沒到期：鎖；到期那一刻（now == until）：放行（釘住 now < until，不是 <=）
    assert protected.account_locked(state, "照服員 A", AT_TEN + protected.BLOCK - timedelta(seconds=1)) is True
    assert protected.account_locked(state, "照服員 A", AT_TEN + protected.BLOCK) is False


def test_記帳號失敗_剛好落在視窗邊界的那筆不算():
    state = fresh().state
    name = "照服員 A"
    inside = [AT_TEN - protected.WINDOW + timedelta(seconds=1)] * (protected.THRESHOLD - 2)
    state.guard.account_wrongs[name] = [AT_TEN - protected.WINDOW, *inside]  # 多塞一筆剛好在視窗邊界
    # 邊界那筆被排除 → 這次失敗後視窗內只有 THRESHOLD-1 筆 → 還不到門檻、不鎖（釘住 t > now-WINDOW，不是 >=）
    assert protected.record_account_wrong(state, name, AT_TEN) is False


def test_unlock_路由_督導登入後解自己管的照服員():
    app = fresh()
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    token = app.state.tokens["甲據點督導"]  # 督導登入後持有的代號
    reply = TestClient(app).post("/unlock", headers={"X-Lab-Token": token}, json={"帳號": "照服員 A"})
    assert reply.status_code == 200
    assert reply.json() == {"訊息": "已解鎖"}  # 回應鍵和內容都釘住
    assert not protected.account_locked(app.state, "照服員 A", AT_TEN)


def test_unlock_路由_越權被擋():
    app = fresh()
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    token = app.state.tokens["乙據點督導"]
    reply = TestClient(app).post("/unlock", headers={"X-Lab-Token": token}, json={"帳號": "照服員 A"})
    assert reply.status_code == 403
    assert reply.json() == {"訊息": protected.NO_PERMISSION}


def test_unlock_路由_沒帶代號回401_計數不歸零_留紀錄():
    app = fresh()
    app.state.guard.account_wrongs["照服員 A"] = [AT_TEN] * 9
    # 身分不讀內容裡的「督導」：沒帶代號就是沒登入，就算內容冒充督導也一樣 401
    reply = TestClient(app).post("/unlock", json={"督導": "甲據點督導", "帳號": "照服員 A"})
    assert reply.status_code == 401
    assert reply.json() == {"訊息": protected.NOT_LOGGED_IN}
    assert len(app.state.guard.account_wrongs["照服員 A"]) == 9  # 計數沒被歸零
    assert any("未登入的請求想解鎖 照服員 A，被擋（沒有登入）" in line for line in app.state.guard.unlock_log)


def test_unlock_路由_亂編代號也回401():
    app = fresh()
    reply = TestClient(app).post(
        "/unlock", headers={"X-Lab-Token": "bogus-not-a-real-token"}, json={"督導": "甲據點督導", "帳號": "照服員 A"})
    assert reply.status_code == 401
    assert reply.json() == {"訊息": protected.NOT_LOGGED_IN}


def test_unlock_路由_照服員拿自己代號冒充督導也被擋():
    app = fresh()
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    token = app.state.tokens["照服員 A"]  # 用代號查出是照服員 A、誰也管不了；內容填的督導名字不算
    reply = TestClient(app).post(
        "/unlock", headers={"X-Lab-Token": token}, json={"督導": "甲據點督導", "帳號": "照服員 A"})
    assert reply.status_code == 403
    assert any("照服員 A 想解鎖 照服員 A，被擋（沒有權限）" in line for line in app.state.guard.unlock_log)


def test_unlock_成功紀錄用代號查出的操作者():
    app = fresh()
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    code, _ = protected.unlock(app.state, app.state.tokens["甲據點督導"], "照服員 A", "203.0.113.10", AT_TEN)
    assert code == 200
    assert any("甲據點督導 解鎖 照服員 A" in line for line in app.state.guard.unlock_log)


# ── 清理：過期計數會被掃掉、鎖定／被擋中的留著、最多每分鐘掃一次 ──

def test_清理_過期又沒鎖的帳號被掃掉_視窗內的留著():
    app = fresh()
    g = app.state.guard
    g.account_wrongs["過期帳號"] = [AT_TEN - protected.WINDOW]                        # 剛好滿 15 分 → 過期
    g.account_wrongs["新鮮帳號"] = [AT_TEN - protected.WINDOW + timedelta(seconds=1)]  # 還在視窗內
    protected.sweep(app.state, AT_TEN)
    assert "過期帳號" not in g.account_wrongs
    assert g.account_wrongs["新鮮帳號"]


def test_清理_鎖定中的帳號不掃_到期的鎖定標記清掉():
    app = fresh()
    g = app.state.guard
    g.account_wrongs["鎖定帳號"] = [AT_TEN - protected.WINDOW]
    g.account_locked_until["鎖定帳號"] = AT_TEN + timedelta(seconds=1)  # 還鎖著 → 不清
    g.account_locked_until["到期帳號"] = AT_TEN                          # 到期（<= now）→ 清
    protected.sweep(app.state, AT_TEN)
    assert "鎖定帳號" in g.account_wrongs
    assert "鎖定帳號" in g.account_locked_until
    assert "到期帳號" not in g.account_locked_until


def test_清理_位址也一起清_被擋中的留著():
    app = fresh()
    g = app.state.guard
    g.source_wrongs["1.1.1.1"] = [AT_TEN - protected.WINDOW]      # 過期、沒被擋 → 清
    g.source_wrongs["2.2.2.2"] = [AT_TEN - protected.WINDOW]      # 過期但被擋中 → 留
    g.source_blocked_until["2.2.2.2"] = AT_TEN + timedelta(seconds=1)
    g.source_blocked_until["3.3.3.3"] = AT_TEN                    # 到期 → 清
    protected.sweep(app.state, AT_TEN)
    assert "1.1.1.1" not in g.source_wrongs
    assert "2.2.2.2" in g.source_wrongs
    assert "3.3.3.3" not in g.source_blocked_until


def test_清理節流_第一次登入就掃_59秒不掃_60秒才掃():
    app = fresh()
    g = app.state.guard
    protected.attempt_login(app.state, "照服員 A", "x", "9.9.9.9", AT_TEN)
    assert g.last_sweep == AT_TEN  # 第一次（last_sweep 從 None 起）就掃
    g.account_wrongs["過客"] = [AT_TEN - protected.WINDOW]  # 塞一筆過期的
    protected.attempt_login(app.state, "照服員 A", "x", "9.9.9.9", AT_TEN + timedelta(seconds=59))
    assert "過客" in g.account_wrongs  # 距上次掃描才 59 秒，不掃
    protected.attempt_login(app.state, "照服員 A", "x", "9.9.9.9", AT_TEN + timedelta(seconds=60))
    assert "過客" not in g.account_wrongs  # 滿 60 秒才掃掉


# ── 解鎖的次數限制：沒成功的 401／403 算進位址、200 穿過封鎖、告警紀錄也清 ──

def test_unlock_匿名解鎖到門檻就回429_之後不再留紀錄():
    app = fresh()
    src = "198.51.100.23"
    series = [protected.unlock(app.state, None, "照服員 A", src, AT_TEN) for _ in range(protected.THRESHOLD)]
    assert all(c == 401 for c, _ in series[:-1])          # 前 9 次 401
    assert series[-1][0] == 429                           # 第 10 次（滿門檻）429
    assert len(app.state.guard.unlock_log) == protected.THRESHOLD - 1  # 被擋那次不留、只有前 9 筆
    assert len(app.state.guard.source_wrongs[src]) == protected.THRESHOLD  # 滿門檻那次記進來，共 10 筆
    again = protected.unlock(app.state, None, "照服員 A", src, AT_TEN)  # 已被擋：再來還是 429、紀錄不變
    assert again[0] == 429
    assert len(app.state.guard.unlock_log) == protected.THRESHOLD - 1
    # 已被擋的位址再來，是在 source_blocked 那關就擋下、不再往 source_wrongs 塞（記憶體不再長）
    assert len(app.state.guard.source_wrongs[src]) == protected.THRESHOLD


def test_unlock_越權403也算進位址失敗_滿門檻回429():
    app = fresh()
    src = "198.51.100.24"
    token = app.state.tokens["照服員 A"]  # 照服員 A 誰也管不了 → 想解別人一律 403
    series = [protected.unlock(app.state, token, "照服員 B", src, AT_TEN) for _ in range(protected.THRESHOLD)]
    assert all(c == 403 for c, _ in series[:-1])          # 前 9 次 403（和登入共用同一個位址計數）
    assert series[-1][0] == 429                           # 第 10 次 429
    assert len(app.state.guard.unlock_log) == protected.THRESHOLD - 1


def test_unlock_成功解鎖穿過位址封鎖_且不算進位址失敗():
    app = fresh()
    src = "198.51.100.25"
    app.state.guard.account_locked_until["照服員 A"] = AT_TEN + protected.BLOCK
    app.state.guard.source_blocked_until[src] = AT_TEN + protected.BLOCK  # 這個位址已被擋
    token = app.state.tokens["甲據點督導"]  # 真的管 照服員 A
    code, _ = protected.unlock(app.state, token, "照服員 A", src, AT_TEN)
    assert code == 200                                    # 成功解鎖穿過位址封鎖
    assert not protected.account_locked(app.state, "照服員 A", AT_TEN)
    assert src not in app.state.guard.source_wrongs       # 成功那次沒算進位址失敗


def test_清理_告警用的被鎖紀錄_過期清掉_視窗內留著():
    app = fresh()
    g = app.state.guard
    g.locks = [(AT_TEN - protected.ALERT_WINDOW, "舊"),                         # 剛好滿 10 分 → 清
               (AT_TEN - protected.ALERT_WINDOW + timedelta(seconds=1), "新")]  # 視窗內 → 留
    protected.sweep(app.state, AT_TEN)
    assert [n for _, n in g.locks] == ["新"]


# ── 服務進入點 app 改成「用到時才建」（lazy）：匯入時不先算 600000 次雜湊 ──

def test_模組app_用到時才建且只建一次_u07(monkeypatch):
    import app.units.u07_brute_force.protected as p
    monkeypatch.setattr(p, "_app", None)   # 從「還沒建過」開始；測完 monkeypatch 會還原
    calls = []
    monkeypatch.setattr(p, "create_app", lambda: calls.append(1) or object())
    first = p.app                 # 取用 .app（uvicorn module:app）時才呼叫 create_app
    second = p.app
    assert first is second        # 取用兩次拿到同一個物件（不是每次重建）
    assert calls == [1]           # 只建一次：取用兩次 create_app 還是只被呼叫一次
    with pytest.raises(AttributeError, match="沒這個東西"):
        _ = p.沒這個東西          # 其他屬性照常報 AttributeError


def test_模組app_用到時才建且只建一次_u06(monkeypatch):
    import app.units.u06_timing_user_enum.protected as p6
    monkeypatch.setattr(p6, "_app", None)
    calls = []
    monkeypatch.setattr(p6, "create_app", lambda: calls.append(1) or object())
    first = p6.app
    second = p6.app
    assert first is second
    assert calls == [1]
    with pytest.raises(AttributeError, match="沒這個東西"):
        _ = p6.沒這個東西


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
