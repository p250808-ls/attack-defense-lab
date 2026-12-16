"""把 specs/u06_試出帳號.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

時間由規格的「假設 現在是……」決定（假時鐘），不用電腦時鐘；每個場景用全新的防護版。
失敗的次數、被擋下的狀態直接寫進防護版的帳本，不真的量回應時間。
攻擊手法用「有沒有算密碼雜湊」當時間的替身（會洩漏的登入 / 固定時間的登入），不碰電腦時鐘、不啟動漏洞版。
正確密碼只有這個測試知道（從假資料拿）；攻擊腳本只送固定假密碼，不知道任何人的密碼。
測試一律用 iterations=1000 讓雜湊算得快；只有「正式迭代次數」那個場景建立預設的防護版（600000），而且只讀設定不真的算。
"""
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when
from starlette.testclient import TestClient

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_PROBE_PASSWORD
from app.units.u06_timing_user_enum import attack, protected

scenarios("../specs/u06_試出帳號.feature")

ADDR = r"(?P<addr>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
TEST_ITERATIONS = 1000  # 測試用的迭代次數（跑得快）；正式值是 protected.ITERATIONS=600000
WRONG_PW = "WRONG-PASSWORD-NOT-REAL"  # 一個不對的密碼
GHOST = "王大明（假）"  # 一個不存在的帳號
REAL = list(FAKE_CARE_ACCOUNTS)  # 有註冊的帳號（伺服器才知道；給登入替身用）
ORIG_PBKDF2 = protected.hashlib.pbkdf2_hmac  # 真正的雜湊函式，間諜一律包在它外面（不互相疊到）
CANDIDATES = ["照服員 A", "照服員 B", "甲據點督導", "乙據點督導", "王大明（假）", "李小華（假）"]


def correct_pw(name: str) -> str:
    return FAKE_CARE_ACCOUNTS[name]["密碼"]


@pytest.fixture
def world():
    return {}


def _fresh(world):
    world.setdefault("now", datetime(2026, 12, 16, 10, 0, 0))
    if "app" not in world:
        world["app"] = protected.create_app(clock=lambda: world["now"], iterations=TEST_ITERATIONS)
        world["responses"] = []


def login(world, source: str, name: str, password: str) -> None:
    code, payload = protected.attempt_login(world["app"].state, name, password, source, world["now"])
    world["responses"].append((code, payload))


def fail_login(world, source: str) -> None:
    login(world, source, GHOST, WRONG_PW)


def last(world):
    return world["responses"][-1]


def _who(world, token: str) -> str | None:
    return protected.whoami(world["app"].state, token)


# ── 假設 ──

@given(parsers.re(r"現在是「(?P<when>.+)」"))
def _now(world, when):
    world["now"] = datetime.strptime(when, "%Y-%m-%d %H:%M:%S")
    _fresh(world)


@given(parsers.re(r"同一個連線位址 15 分鐘內登入失敗「(?P<n>\d+)」次就擋下，"
                  r"擋「(?P<block>\d+)」分鐘，成功登入不會清掉失敗的次數"))
def _limits(world, n, block):
    _fresh(world)
    assert protected.THRESHOLD == int(n)
    assert protected.BLOCK == timedelta(minutes=int(block))
    assert protected.WINDOW == timedelta(minutes=15)


@given("有一個會洩漏「有沒有真的算密碼雜湊」的登入（帳號不存在就不算、馬上回）")
def _leaky(world):
    world["oracle"] = attack.leaky_oracle(REAL)


@given("有一個固定時間的登入（不管帳號存不存在都用一樣的設定算一次密碼雜湊）")
def _consttime(world):
    world["oracle"] = attack.consttime_oracle(REAL)


@given(parsers.re(r"測試用的迭代次數設為「(?P<n>\d+)」"))
def _test_iterations(world, n):
    _fresh(world)
    assert world["app"].state.iterations == int(n)


@given(parsers.re(r"連線位址「" + ADDR + r"」在 15 分鐘內已經登入失敗「(?P<n>\d+)」次"))
def _wrong_recent(world, addr, n):
    _fresh(world)
    world["app"].state.guard.wrongs[addr] = [world["now"]] * int(n)


@given(parsers.re(r"連線位址「" + ADDR + r"」在 15 分鐘內用不存在的帳號「[^」]+」登入失敗「(?P<n>\d+)」次"))
def _wrong_recent_ghost(world, addr, n):
    _fresh(world)
    world["app"].state.guard.wrongs[addr] = [world["now"]] * int(n)


@given(parsers.re(r"連線位址「" + ADDR + r"」在「(?P<when>.+)」登入失敗「(?P<n>\d+)」次"))
def _wrong_at(world, addr, when, n):
    _fresh(world)
    world["app"].state.guard.wrongs[addr] = [datetime.strptime(when, "%Y-%m-%d %H:%M:%S")] * int(n)


@given(parsers.re(r"連線位址「" + ADDR + r"」在「(?P<when>.+)」已經登入失敗「(?P<n>\d+)」次被擋下"))
def _blocked(world, addr, when, n):
    _fresh(world)
    moment = datetime.strptime(when, "%Y-%m-%d %H:%M:%S")
    world["app"].state.guard.wrongs[addr] = [moment] * int(n)
    world["app"].state.guard.blocked_until[addr] = moment + protected.BLOCK


@given(parsers.re(r"連線位址「" + ADDR + r"」在 15 分鐘內沒有登入失敗紀錄"))
def _no_recent(world, addr):
    _fresh(world)


@given(parsers.re(r"「(?P<name>[^」]+)」這個帳號存在，「(?P<ghost>[^」]+)」這個帳號不存在"))
def _exists_notexist(world, name, ghost):
    _fresh(world)
    assert name in FAKE_CARE_ACCOUNTS
    assert ghost not in FAKE_CARE_ACCOUNTS


@given(parsers.re(r"連線位址「" + ADDR + r"」是甲據點對外共用的位址"))
def _shared_addr(world, addr):
    _fresh(world)


@given(parsers.re(r"照服員「(?P<name>[^」]+)」從連線位址「" + ADDR + r"」登入失敗「(?P<n>\d+)」次"))
def _caregiver_fails(world, name, addr, n):
    _fresh(world)
    for _ in range(int(n)):
        login(world, addr, name, WRONG_PW)


# ── 當 ──

def _recording(world):
    """包一層登入，把攻擊腳本每次實際送出的密碼記下來（用來比對真的送出什麼，不是看原始碼）。"""
    world["sent_passwords"] = []
    oracle = world["oracle"]

    def ask(name, password):
        world["sent_passwords"].append(password)
        return oracle(name, password)

    return ask


@when(parsers.re(r"攻擊腳本拿候選名單「(?P<names>[^」]+)」一個一個去試"))
def _enum(world, names):
    candidates = names.split("、")
    world["found"], world["queries"] = attack.enumerate_accounts(_recording(world), candidates)


@when("攻擊腳本拿同一份候選名單一個一個去試")
def _enum_same(world):
    world["found"], world["queries"] = attack.enumerate_accounts(_recording(world), CANDIDATES)


@when("防護版收到一個不存在帳號的登入")
def _spy_missing(world, monkeypatch):
    world.setdefault("spy", {})["不存在"] = _spy_login(world, monkeypatch, GHOST, WRONG_PW)


@when("防護版收到一個存在帳號、但密碼錯誤的登入")
def _spy_wrongpw(world, monkeypatch):
    world.setdefault("spy", {})["密碼錯誤"] = _spy_login(world, monkeypatch, "照服員 A", WRONG_PW)


def _spy_login(world, monkeypatch, name, password):
    calls = []
    monkeypatch.setattr(protected.hashlib, "pbkdf2_hmac",
                        lambda *a, **k: calls.append((a[0], a[3])) or ORIG_PBKDF2(*a, **k))
    protected.attempt_login(world["app"].state, name, password, "203.0.113.10", world["now"])
    return calls


@when("建立防護版時沒有特別傳入迭代次數")
def _default_app(world):
    world["default_app"] = protected.create_app()


@when(parsers.re(r"有人用「(?P<name>[^」]+)」加任何密碼登入"))
def _identical_ghost(world, name):
    login(world, "203.0.113.10", name, "anything")


@when(parsers.re(r"有人用「(?P<name>[^」]+)」加錯的密碼登入"))
def _identical_wrong(world, name):
    login(world, "203.0.113.10", name, WRONG_PW)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再用「[^」]+」登入失敗一次"))
def _one_fail_ghost(world, addr):
    login(world, addr, GHOST, WRONG_PW)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再登入失敗一次$"))
def _one_fail(world, addr):
    fail_login(world, addr)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再登入失敗「(?P<n>\d+)」次"))
def _n_fail(world, addr, n):
    for _ in range(int(n)):
        fail_login(world, addr)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」用自己的帳號「(?P<name>[^」]+)」正確登入一次"))
def _attacker_self(world, addr, name):
    login(world, addr, name, correct_pw(name))


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」用正確的帳號密碼登入$"))
def _attacker_correct(world, addr):
    login(world, addr, "照服員 A", correct_pw("照服員 A"))


@when(parsers.re(r"照服員「(?P<name>[^」]+)」用正確的帳號密碼從連線位址「" + ADDR + r"」登入"))
def _caregiver_login(world, name, addr):
    login(world, addr, name, correct_pw(name))


@when(parsers.re(r"照服員「(?P<name>[^」]+)」從連線位址「" + ADDR + r"」用正確的帳號密碼登入"))
def _caregiver_login2(world, name, addr):
    login(world, addr, name, correct_pw(name))


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再登入失敗一次，並在請求標頭謊報自己是「(?P<claim>[\d.]+)」"))
def _fail_with_lie(world, addr, claim):
    # 真的走 HTTP 路由：連線位址是 addr，但標頭謊報成 claim。路由要用連線位址認，不可以信任這些標頭。
    client = TestClient(world["app"], client=(addr, 54321))
    reply = client.post("/login", json={"帳號": GHOST, "密碼": WRONG_PW}, headers={
        "X-Forwarded-For": claim, "X-Real-IP": claim, "Forwarded": f"for={claim}"})
    world["responses"].append((reply.status_code, reply.json()))


@when(parsers.re(r"現在變成「(?P<when>.+)」"))
def _later(world, when):
    world["now"] = datetime.strptime(when, "%Y-%m-%d %H:%M:%S")


@when(parsers.re(r"攻擊者用「(?P<n>\d+)」個不同的連線位址，每個位址各登入失敗「(?P<each>\d+)」次"))
def _spread(world, n, each):
    world["spread_last"] = {}
    for i in range(int(n)):
        addr = f"198.51.100.{i + 1}"
        for _ in range(int(each)):
            fail_login(world, addr)
        world["spread_last"][addr] = last(world)


@when("我分別用「會洩漏的登入」和「固定時間的登入」各跑一次試帳號")
def _report(world):
    world["report"] = attack.report(CANDIDATES, REAL)


# ── 那麼 ──

@then(parsers.re(r"攻擊腳本判定存在的帳號是「(?P<names>[^」]+)」"))
def _found(world, names):
    assert world["found"] == names.split("、")


@then(parsers.re(r"攻擊腳本一共試了「(?P<n>\d+)」次$"))
def _queries(world, n):
    assert world["queries"] == int(n)


@then(parsers.re(r"攻擊腳本每次送出的密碼都是固定假密碼「(?P<pw>[^」]+)」，從頭到尾沒有用到任何帳號真正的密碼"))
def _probe_pw(world, pw):
    sent = world["sent_passwords"]  # 剛才那一輪攻擊實際送出的每一個密碼
    assert len(sent) == len(CANDIDATES)  # 六個候選各送一次
    assert all(password == pw for password in sent)  # 每次送出的都是規格裡那個固定假密碼
    # 原始碼裡也不能出現任何帳號真正的密碼（攻擊腳本根本不知道）
    source = Path("app/units/u06_timing_user_enum/attack.py").read_text(encoding="utf-8")
    assert all(acc["密碼"] not in source for acc in FAKE_CARE_ACCOUNTS.values())


@then(parsers.re(r"攻擊腳本試了「(?P<n>\d+)」次，六個候選回報的都是「(?P<signal>[^」]+)」，"
                 r"判定「(?P<verdict>[^」]+)」"))
def _enum_cannot(world, n, signal, verdict):
    assert world["queries"] == int(n)
    # 六個候選實際回報的訊號：固定時間的登入一律「有算」（都回報 1.0）
    reported = "有算" if all(world["oracle"](name, FAKE_PROBE_PASSWORD) == 1.0 for name in CANDIDATES) else "不一樣"
    assert reported == signal
    # 訊號都一樣 → 試不出存在的帳號（found 是 None）
    outcome = "分不出哪些帳號存在" if world["found"] is None else "試出了存在的帳號"
    assert outcome == verdict


@then(parsers.re(r"兩種情況算密碼雜湊的次數都是「(?P<n>\d+)」次"))
def _spy_count(world, n):
    assert len(world["spy"]["不存在"]) == int(n)
    assert len(world["spy"]["密碼錯誤"]) == int(n)


@then(parsers.re(r"兩種情況實際呼叫時用的設定都一樣：演算法「(?P<algo>[^」]+)」、迭代次數「(?P<iters>\d+)」"))
def _spy_settings(world, algo, iters):
    for calls in world["spy"].values():
        hash_name, iterations = calls[0]
        assert f"pbkdf2_hmac-{hash_name}" == algo
        assert iterations == int(iters)


@then(parsers.re(r"防護版算密碼雜湊用的迭代次數是「(?P<n>\d+)」"))
def _default_iters(world, n):
    assert world["default_app"].state.iterations == int(n)


@then(parsers.re(r"兩次的回應完全一樣：代碼都是「(?P<code>\d+)」，完整內容都是「(?P<body>.+)」"))
def _two_identical(world, code, body):
    first, second = world["responses"][-2], world["responses"][-1]
    assert first == second
    assert first[0] == int(code)
    assert first[1] == json.loads(body)


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」$"))
def _code_msg(world, code, msg):
    assert last(world)[0] == int(code)
    assert last(world)[1].get("訊息") == msg


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，拿到一個登入代號，用它查得到自己的帳號是「(?P<who>[^」]+)」"))
def _code_token_who(world, code, who):
    code_, payload = last(world)
    assert code_ == int(code)
    assert _who(world, payload["登入代號"]) == who


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」"))
def _nth_code_msg(world, no, code, msg):
    code_, payload = world["responses"][int(no) - 1]
    assert code_ == int(code)
    assert payload.get("訊息") == msg


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」，拿到一個登入代號，"
                 r"用它查得到自己的帳號是「(?P<who>[^」]+)」"))
def _nth_code_token_who(world, no, code, who):
    code_, payload = world["responses"][int(no) - 1]
    assert code_ == int(code)
    assert _who(world, payload["登入代號"]) == who


@then(parsers.re(r"一共寄出「(?P<n>\d+)」封告警給「(?P<to>.+)」，內容是「(?P<text>.+)」"))
def _alerts(world, n, to, text):
    assert world["app"].state.outbox == [{"收件人": to, "內容": text}] * int(n)


@then(parsers.re(r"被擋下的位址有「(?P<n>\d+)」個，每個位址最後一次的回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」"))
def _none_blocked(world, n, code, msg):
    blocked = [a for a, until in world["app"].state.guard.blocked_until.items() if world["now"] < until]
    assert len(blocked) == int(n)
    assert all(r[0] == int(code) and r[1].get("訊息") == msg for r in world["spread_last"].values())


@then(parsers.re(r"靠固定時間的登入，攻擊腳本試了「(?P<n>\d+)」次還是分不出哪些帳號存在"))
def _consttime_fail(world, n):
    found, queries = attack.enumerate_accounts(attack.consttime_oracle(REAL), CANDIDATES)
    assert found is None
    assert queries == int(n)


@then(parsers.re(r"報告裡有「(?P<line>.+)」"))
def _report_has(world, line):
    assert line in world["report"], "\n".join(world["report"])
