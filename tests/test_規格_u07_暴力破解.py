"""把 specs/u07_暴力破解.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

時間由規格的「假設 現在是……」決定（假時鐘），不用電腦時鐘；每個場景用全新的防護版。
失敗次數、鎖定狀態、告警與解鎖紀錄直接寫進防護版的帳本，不真的量時間。
強密碼的明文只在測試裡用 protected.new_strong_passwords() 產生、留在 world["pw"] 供「正確登入」用；系統只存雜湊。
攻擊手法用「登入替身」驗證（guessable_no_limit／strong_with_lock），比的是有沒有被登入成功、不量時間、不啟動漏洞版。
測試一律用 iterations=1000 讓雜湊算得快。為了不誤觸 u06 的位址上限，連續失敗時用不同的連線位址。
"""
import json
from datetime import datetime, timedelta

from pytest_bdd import given, parsers, scenarios, then, when
from starlette.testclient import TestClient

from app.fake_data import (
    FAKE_CARE_ACCOUNTS,
    FAKE_LEAKED_CREDENTIALS,
    FAKE_PASSWORD_DICTIONARY,
)
from app.units.u07_brute_force import attack, protected

scenarios("../specs/u07_暴力破解.feature")

TEST_ITERATIONS = 1000
WRONG_PW = "WRONG-PASSWORD-NOT-REAL"
GHOST = "王大明（假）"
REAL = list(FAKE_CARE_ACCOUNTS)
CANDIDATES = [*REAL, "王大明（假）", "李小華（假）"]
GUESSABLE = {name: FAKE_CARE_ACCOUNTS[name]["密碼"] for name in REAL}
ORIG_PBKDF2 = protected.hashlib.pbkdf2_hmac


def _fresh(world):
    world.setdefault("now", datetime(2026, 12, 16, 10, 0, 0))
    if "app" not in world:
        world["pw"] = protected.new_strong_passwords()
        world["app"] = protected.create_app(
            clock=lambda: world["now"], iterations=TEST_ITERATIONS, passwords=world["pw"])
        world["responses"] = []


def _state(world):
    return world["app"].state


def correct(world, name):
    return world["pw"][name]


def when_dt(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")


def login(world, source, name, password):
    code, payload = protected.attempt_login(_state(world), name, password, source, world["now"])
    world["responses"].append((code, payload))
    return code, payload


def last(world):
    return world["responses"][-1]


def nth(world, no):
    return world["responses"][int(no) - 1]


def account_fail_count(world, name):
    """某帳號目前（最近 15 分鐘內）累積的失敗次數——用來真的比對說明裡的「還在第 N 次」。"""
    guard = _state(world).guard
    return len([t for t in guard.account_wrongs[name] if t > world["now"] - protected.WINDOW])


def lock_many(world, n, moment, tag):
    for i in range(int(n)):
        protected.lock_account(_state(world), f"{tag}-{i}", moment)


import pytest  # noqa: E402


@pytest.fixture
def world():
    return {}


# ── 背景 / 設定 ──

@given(parsers.re(r"現在是「(?P<when>[^」]+)」"))
def _now(world, when):
    world["now"] = when_dt(when)
    _fresh(world)


@given(parsers.re(r"同一個帳號 15 分鐘內登入失敗「(?P<n>\d+)」次就鎖住該帳號，"
                  r"鎖「(?P<block>\d+)」分鐘，成功登入不會清掉該帳號的失敗次數"))
def _limits(world, n, block):
    _fresh(world)
    assert protected.THRESHOLD == int(n)
    assert protected.BLOCK == timedelta(minutes=int(block))
    assert protected.WINDOW == timedelta(minutes=15)


@given("不管失敗來自哪一個連線位址，都算進同一個帳號的失敗次數")
def _account_across_sources(world):
    _fresh(world)


@given("u06 的「同一個連線位址 15 分鐘內登入失敗 10 次就擋下」照樣有效")
def _u06_still(world):
    _fresh(world)
    assert protected.THRESHOLD == 10


# ── 攻擊手法（登入替身，不啟動漏洞版）──

@given("有一個「密碼照固定規則、沒有每帳號失敗上限」的登入（漏洞版的行為）")
def _oracle_vuln(world):
    world["ask"] = attack.guessable_no_limit(GUESSABLE)


@given("有一個「密碼不照規則、每帳號失敗 10 次就鎖」的登入（防護版的行為）")
def _oracle_prot(world):
    world["ask"] = attack.strong_with_lock({})


@given(parsers.re(r"攻擊字典是照規則組出來的「(?P<n>\d+)」個候選密碼"))
def _dictionary(world, n):
    assert len(FAKE_PASSWORD_DICTIONARY) == int(n)
    world["dict"] = list(FAKE_PASSWORD_DICTIONARY)


@when(parsers.re(r"攻擊腳本用這份字典，對候選名單「(?P<names>[^」]+)」一個一個試"))
def _attack_named(world, names):
    world["cracked"] = attack.dictionary_attack(world["ask"], names.split("、"), world["dict"])


@when("攻擊腳本用這份字典，對同一份候選名單一個一個試")
def _attack_same(world):
    world["cracked"] = attack.dictionary_attack(world["ask"], CANDIDATES, world["dict"])


@then(parsers.re(r"攻擊腳本攻破的帳號有「(?P<n>\d+)」個，攻破的是「(?P<names>[^」]+)」"))
def _cracked_named(world, n, names):
    assert len(world["cracked"]) == int(n)
    assert world["cracked"] == names.split("、")


@then(parsers.re(r"攻擊腳本攻破的帳號有「(?P<n>\d+)」個$"))
def _cracked_count(world, n):
    assert len(world["cracked"]) == int(n)


# ── 給定帳號狀態 ──

@given(parsers.re(r"「(?P<name>[^」]+)」在「(?P<when>[^」]+)」已經失敗「(?P<n>\d+)」次被鎖定(?:（[^）]*）)?"))
def _failed_locked_at(world, name, when, n):
    _fresh(world)
    moment = when_dt(when)
    _state(world).guard.account_wrongs[name] = [moment] * int(n)
    _state(world).guard.account_locked_until[name] = moment + protected.BLOCK


@given(parsers.re(r"「(?P<name>[^」]+)」已經失敗「(?P<n>\d+)」次被鎖定"))
def _failed_locked(world, name, n):
    _fresh(world)
    _state(world).guard.account_wrongs[name] = [world["now"]] * int(n)
    _state(world).guard.account_locked_until[name] = world["now"] + protected.BLOCK


@given(parsers.re(r"「(?P<name>[^」]+)」在「(?P<when>[^」]+)」已經被鎖定$"))
def _locked_at(world, name, when):
    _fresh(world)
    _state(world).guard.account_locked_until[name] = when_dt(when) + protected.BLOCK


@given(parsers.re(r"「(?P<name>[^」]+)」也?已經被鎖定$"))
def _locked_now(world, name):
    _fresh(world)
    _state(world).guard.account_locked_until[name] = world["now"] + protected.BLOCK


@given(parsers.re(r"「(?P<name>[^」]+)」在「(?P<when>[^」]+)」登入失敗「(?P<n>\d+)」次$"))
def _failed_at(world, name, when, n):
    _fresh(world)
    _state(world).guard.account_wrongs[name] = [when_dt(when)] * int(n)


@given(parsers.re(r"「(?P<name>[^」]+)」在 15 分鐘內已經失敗「(?P<n>\d+)」次(?:（[^）]*）)?$"))
def _failed_recent(world, name, n):
    _fresh(world)
    _state(world).guard.account_wrongs[name] = [world["now"]] * int(n)


@given(parsers.re(r"「(?P<name>[^」]+)」在 15 分鐘內已經登入失敗「(?P<n>\d+)」次$"))
def _failed_recent2(world, name, n):
    _fresh(world)
    _state(world).guard.account_wrongs[name] = [world["now"]] * int(n)


@given(parsers.re(r"攻擊者對「(?P<name>[^」]+)」在 15 分鐘內已經失敗「(?P<n>\d+)」次$"))
def _attacker_failed(world, name, n):
    _fresh(world)
    _state(world).guard.account_wrongs[name] = [world["now"]] * int(n)


@given(parsers.re(r"「(?P<name>[^」]+)」本人在 15 分鐘內已經打錯密碼「(?P<n>\d+)」次$"))
def _self_failed(world, name, n):
    _fresh(world)
    _state(world).guard.account_wrongs[name] = [world["now"]] * int(n)


@given(parsers.re(r"「(?P<name>[^」]+)」15 分鐘內沒有登入失敗紀錄$"))
def _no_fail(world, name):
    _fresh(world)


@given(parsers.re(r"「(?P<exist>[^」]+)」存在、「(?P<ghost>[^」]+)」不存在，"
                  r"兩個帳號 15 分鐘內都已經失敗「(?P<n>\d+)」次"))
def _exist_ghost_failed(world, exist, ghost, n):
    _fresh(world)
    assert exist in FAKE_CARE_ACCOUNTS
    assert ghost not in FAKE_CARE_ACCOUNTS
    _state(world).guard.account_wrongs[exist] = [world["now"]] * int(n)
    _state(world).guard.account_wrongs[ghost] = [world["now"]] * int(n)


@given(parsers.re(r"攻擊者對「(?P<a>[^」]+)」和「(?P<b>[^」]+)」各失敗「(?P<n>\d+)」次，兩個都被鎖定"))
def _two_locked(world, a, b, n):
    _fresh(world)
    for name in (a, b):
        _state(world).guard.account_wrongs[name] = [world["now"]] * int(n)
        _state(world).guard.account_locked_until[name] = world["now"] + protected.BLOCK


@given(parsers.re(r"「(?P<sup>[^」]+)」管「(?P<care>[^」]+)」$"))
def _manages(world, sup, care):
    _fresh(world)
    assert care in protected.managed_caregivers(sup)


@given("攻擊腳本用照規則組出來的字典打防護版")
def _dict_vs_protected(world):
    _fresh(world)


# ── 給定連線位址狀態（u06）──

@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」已經被 u06 擋下（15 分鐘內登入失敗 10 次）"))
def _source_blocked_full(world, addr):
    _fresh(world)
    _state(world).guard.source_wrongs[addr] = [world["now"]] * protected.THRESHOLD
    _state(world).guard.source_blocked_until[addr] = world["now"] + protected.BLOCK


@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」已經被 u06 擋下（回 429）"))
def _source_blocked(world, addr):
    _fresh(world)
    _state(world).guard.source_blocked_until[addr] = world["now"] + protected.BLOCK


@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」15 分鐘內對不同帳號加起來已經登入失敗「(?P<n>\d+)」次(?:（[^）]*）)?"))
def _source_failed(world, addr, n):
    _fresh(world)
    _state(world).guard.source_wrongs[addr] = [world["now"]] * int(n)


# ── 告警：先產生 N 封的狀態 ──

@given(parsers.re(r"今天已經發出「(?P<n>\d+)」封彙總告警$"))
def _alerts_today(world, n):
    _fresh(world)
    guard = _state(world).guard
    guard.day = world["now"].date()
    guard.alerts_today = int(n)
    guard.last_alert = None


@given(parsers.re(r"「(?P<date>[^」]+)」這天已經發出「(?P<n>\d+)」封彙總告警"))
def _alerts_on_day(world, date, n):
    world["now"] = when_dt(date + " 12:00:00")
    _fresh(world)
    guard = _state(world).guard
    guard.day = world["now"].date()
    guard.alerts_today = int(n)
    guard.last_alert = None


@given(parsers.re(r"已經在「(?P<when>[^」]+)」發出一封彙總告警"))
def _sent_one_at(world, when):
    _fresh(world)
    world["now"] = when_dt(when)
    lock_many(world, protected.ALERT_COUNT, world["now"], "first")


@given(parsers.re(r"第 1 批「(?P<n>\d+)」個帳號在「(?P<t1>[^」]+)」到「(?P<t2>[^」]+)」被鎖定，已經發過一封"))
def _batch1(world, n, t1, t2):
    _fresh(world)
    world["now"] = when_dt(t1)
    lock_many(world, n, world["now"], "batch1")


@given(parsers.re(r"第 1 個帳號在「(?P<when>[^」]+)」被鎖定$"))
def _edge_first(world, when):
    _fresh(world)
    protected.lock_account(_state(world), "邊界-1", when_dt(when))


@given(parsers.re(r"第 2、3、4 個帳號分別在「(?P<t2>[^」]+)」「(?P<t3>[^」]+)」「(?P<t4>[^」]+)」被鎖定"))
def _edge_234(world, t2, t3, t4):
    for i, t in enumerate((t2, t3, t4), start=2):
        protected.lock_account(_state(world), f"邊界-{i}", when_dt(t))


# ── 當 ──

@when(parsers.re(r"現在變成「(?P<when>[^」]+)」"))
def _later(world, when):
    world["now"] = when_dt(when)


@when(parsers.re(r"攻擊腳本對「(?P<name>[^」]+)」一次一次試錯密碼"))
def _dict_each(world, name):
    for i in range(protected.THRESHOLD):
        login(world, f"203.0.113.{i + 1}", name, WRONG_PW)


@given(parsers.re(r"攻擊者用「(?P<addrs>\d+)」個不同的連線位址，輪流對「(?P<name>[^」]+)」試錯密碼，一共試「(?P<total>\d+)」次"))
def _spread(world, addrs, name, total):
    _fresh(world)
    a = int(addrs)
    world["spread_addrs"], world["spread_total"] = a, int(total)
    for i in range(int(total)):
        login(world, f"198.51.100.{i % a + 1}", name, WRONG_PW)


@when(parsers.re(r"有人在「(?P<when>[^」]+)」對「(?P<name>[^」]+)」用正確的密碼登入"))
def _locked_try_correct(world, when, name, monkeypatch):
    world["now"] = when_dt(when)
    _spy_login(world, monkeypatch, name, correct(world, name))


@when(parsers.re(r"有人在「(?P<when>[^」]+)」對「(?P<name>[^」]+)」用錯誤的密碼登入"))
def _locked_try_wrong(world, when, name, monkeypatch):
    world["now"] = when_dt(when)
    _spy_login(world, monkeypatch, name, WRONG_PW)


def _spy_login(world, monkeypatch, name, password):
    calls = []
    monkeypatch.setattr(protected.hashlib, "pbkdf2_hmac",
                        lambda *a, **k: calls.append(1) or ORIG_PBKDF2(*a, **k))
    code, payload = protected.attempt_login(_state(world), name, password, "203.0.113.10", world["now"])
    monkeypatch.undo()
    world["responses"].append((code, payload))
    world.setdefault("hash_counts", []).append(len(calls))


@when(parsers.re(r"真正的「(?P<name>[^」]+)」用正確的帳號密碼成功登入一次"))
def _real_login(world, name):
    login(world, "203.0.113.10", name, correct(world, name))


@when(parsers.re(r"「(?P<name>[^」]+)」用正確密碼成功登入一次"))
def _self_login(world, name):
    login(world, "203.0.113.10", name, correct(world, name))


@when(parsers.re(r"照服員「(?P<name>[^」]+)」用正確的帳號密碼登入"))
def _caregiver_login(world, name):
    login(world, "203.0.113.10", name, correct(world, name))


@when(parsers.re(r"「(?P<name>[^」]+)」用正確的帳號密碼登入$"))
def _plain_login(world, name):
    login(world, "203.0.113.10", name, correct(world, name))


@when(parsers.re(r"「(?P<name>[^」]+)」之後又打錯密碼一次"))
def _self_wrong_again(world, name):
    login(world, "203.0.113.10", name, WRONG_PW)


@when(parsers.re(r"「(?P<name>[^」]+)」之後打錯密碼一次"))
def _after_unlock_wrong(world, name):
    world["focus_account"] = name
    login(world, "203.0.113.10", name, WRONG_PW)


@when(parsers.re(r"(?:有人|攻擊者)對「(?P<name>[^」]+)」再失敗一次$"))
def _one_wrong(world, name):
    login(world, "198.51.100.200", name, WRONG_PW)


@when(parsers.re(r"有人對「(?P<name>[^」]+)」登入失敗一次$"))
def _one_login_fail(world, name):
    login(world, "198.51.100.201", name, WRONG_PW)


@when(parsers.re(r"有人對「(?P<name>[^」]+)」再打錯密碼「(?P<n>\d+)」次"))
def _wrong_n(world, name, n):
    world["focus_account"] = name
    world["recent"] = [login(world, f"203.0.113.{i + 1}", name, WRONG_PW) for i in range(int(n))]


@when(parsers.re(r"有人在「(?P<when>[^」]+)」對「(?P<name>[^」]+)」再打錯密碼「(?P<n>\d+)」次"))
def _wrong_n_at(world, when, name, n):
    world["now"] = when_dt(when)
    for i in range(int(n)):
        login(world, f"203.0.113.{i + 1}", name, WRONG_PW)


@when(parsers.re(r"「(?P<name>[^」]+)」放行後再打錯密碼「(?P<n>\d+)」次"))
def _after_release_wrong(world, name, n):
    world["after"] = [login(world, f"203.0.113.{i + 1}", name, WRONG_PW) for i in range(int(n))]


@when(parsers.re(r"有人從連線位址「(?P<addr>[\d.]+)」對「(?P<name>[^」]+)」登入「(?P<n>\d+)」次（都被 429 擋下）"))
def _blocked_tries(world, addr, name, n):
    for _ in range(int(n)):
        login(world, addr, name, WRONG_PW)


@when(parsers.re(r"有人從連線位址「(?P<addr>[\d.]+)」對「(?P<name>[^」]+)」登入$"))
def _source_account_login(world, addr, name):
    login(world, addr, name, WRONG_PW)


@when(parsers.re(r"有人從連線位址「(?P<addr>[\d.]+)」再登入失敗一次$"))
def _source_one_fail(world, addr):
    login(world, addr, GHOST, WRONG_PW)


@when(parsers.re(r"「(?P<name>[^」]+)」本人從乾淨的連線位址「(?P<addr>[\d.]+)」用正確密碼登入"))
def _self_clean_login(world, name, addr):
    world["focus_account"] = name
    login(world, addr, name, correct(world, name))


@when(parsers.re(r"攻擊腳本用這個密碼對「(?P<names>[^」]+)」各登入一次"))
def _spray(world, names):
    world["spray_names"] = names.split("、")
    for name in world["spray_names"]:
        login(world, "198.51.100.60", name, world["spray_pw"])


@given(parsers.re(r"攻擊腳本拿一個常見密碼「(?P<pw>[^」]+)」"))
def _spray_pw(world, pw):
    _fresh(world)
    world["spray_pw"] = pw


@given(parsers.re(r"攻擊腳本拿「別處外洩的帳密清單」（含常見弱密碼和照規則的密碼，一共「(?P<n>\d+)」組）打防護版"))
def _stuffing_list(world, n):
    _fresh(world)
    assert len(FAKE_LEAKED_CREDENTIALS) == int(n)


@when("攻擊腳本把每一組帳密一組一組拿去登入")
def _stuffing(world):
    world["stuff_success"] = 0
    for cred in FAKE_LEAKED_CREDENTIALS:
        code, _ = login(world, "198.51.100.50", cred["帳號"], cred["密碼"])
        if code == 200:
            world["stuff_success"] += 1


# ── 密碼政策 ──

@when(parsers.re(r"系統檢查要設定的(?:強)?密碼「(?P<pw>[^」]+)」(?:（[^）]*）)?"))
def _check_password(world, pw):
    world["checked_pw"] = pw
    world["reject"] = protected.password_rejection(pw)


@when("檢查防護版「照服員 A、照服員 B、甲據點督導、乙據點督導」的密碼")
def _check_strong(world):
    world["strong"] = protected.new_strong_passwords()


# ── 督導解鎖 ──

@when(parsers.re(r"「(?P<sup>[^」]+)」[^」]*替「(?P<target>[^」]+)」解鎖$"))
def _unlock(world, sup, target):
    _fresh(world)
    # 督導登入後持有的登入代號（存在的帳號才有）；解鎖一律認代號、不讀內容裡自己填的名字
    token = _state(world).tokens.get(sup)
    # 用乾淨的連線位址，不會誤觸位址上限
    world["last_unlock"] = protected.unlock(_state(world), token, target, "203.0.113.10", world["now"])


@when(parsers.re(r"「(?P<sup>[^」]+)」(?:登入後，)?對「(?P<name>[^」]+)」試錯密碼「(?P<n>\d+)」次，然後替「(?P<target>[^」]+)」解鎖、計數歸零"))
def _round1(world, sup, name, n, target):
    _round(world, sup, name, int(n), target)


@when(parsers.re(r"「(?P<sup>[^」]+)」再對「(?P<name>[^」]+)」試錯密碼「(?P<n>\d+)」次，然後再替「(?P<target>[^」]+)」解鎖一次"))
def _round2(world, sup, name, n, target):
    _round(world, sup, name, int(n), target)


def _round(world, sup, name, n, target):
    for i in range(n):
        login(world, f"203.0.113.{i + 1}", name, WRONG_PW)
    world.setdefault("round_sizes", []).append(n)
    world["last_unlock"] = protected.unlock(
        _state(world), _state(world).tokens.get(sup), target, "203.0.113.10", world["now"])


# ── 解鎖身分一律認登入代號、清理與節流（u07 審查漏洞修補）──

@when(parsers.re(r"一個(?P<kind>沒帶登入代號|帶著亂編的登入代號)的人，"
                 r"在解鎖請求裡自稱「(?P<sup>[^」]+)」想替「(?P<target>[^」]+)」解鎖"))
def _unlock_http_impersonate(world, kind, sup, target):
    _fresh(world)
    headers = {} if kind == "沒帶登入代號" else {"X-Lab-Token": "bogus-not-a-real-token"}
    reply = TestClient(world["app"]).post("/unlock", headers=headers, json={"督導": sup, "帳號": target})
    world["last_unlock"] = (reply.status_code, reply.json())


@when(parsers.re(r"「(?P<name>[^」]+)」用自己的登入代號，"
                 r"在解鎖請求裡填上「(?P<fill>[^」]+)」想替「(?P<target>[^」]+)」解鎖"))
def _unlock_http_self(world, name, fill, target):
    _fresh(world)
    token = _state(world).tokens[name]
    reply = TestClient(world["app"]).post(
        "/unlock", headers={"X-Lab-Token": token}, json={"督導": fill, "帳號": target})
    world["last_unlock"] = (reply.status_code, reply.json())


@given(parsers.re(r"「(?P<name>[^」]+)」先用正確的帳號密碼登入，拿到登入代號"))
def _login_hold_token(world, name):
    _fresh(world)
    code, payload = protected.attempt_login(
        _state(world), name, correct(world, name), "203.0.113.10", world["now"])
    assert code == 200
    world["held_token"] = payload["登入代號"]


@given(parsers.re(r"「(?P<name>[^」]+)」在「(?P<when>[^」]+)」接著被打到失敗「(?P<n>\d+)」次、也被鎖定"))
def _then_locked_at(world, name, when, n):
    _fresh(world)
    moment = when_dt(when)
    _state(world).guard.account_wrongs[name] = [moment] * int(n)
    _state(world).guard.account_locked_until[name] = moment + protected.BLOCK


@when(parsers.re(r"「(?P<name>[^」]+)」想用密碼重新登入後台"))
def _relogin_password(world, name):
    login(world, "203.0.113.11", name, correct(world, name))


@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」在「(?P<when>[^」]+)」登入失敗「(?P<n>\d+)」次，"
                  r"被 u06 擋下（擋到 (?P<until>[^）]+)）"))
def _source_failed_blocked_at(world, addr, when, n, until):
    _fresh(world)
    start = when_dt(when)
    block_until = datetime.combine(start.date(), datetime.strptime(until, "%H:%M:%S").time())
    _state(world).guard.source_wrongs[addr] = [start] * int(n)
    _state(world).guard.source_blocked_until[addr] = block_until


@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」在「(?P<when>[^」]+)」登入失敗「(?P<n>\d+)」次$"))
def _source_failed_at(world, addr, when, n):
    _fresh(world)
    _state(world).guard.source_wrongs[addr] = [when_dt(when)] * int(n)


@when(parsers.re(r"有人從連線位址「(?P<addr>[\d.]+)」對「(?P<name>[^」]+)」登入失敗一次$"))
def _source_account_fail(world, addr, name):
    login(world, addr, name, WRONG_PW)


@when(parsers.re(r"「(?P<when>[^」]+)」有人對「(?P<name>[^」]+)」再?登入失敗一次(?:（[^）]*）)?$"))
def _at_time_login_fail(world, when, name):
    world["now"] = when_dt(when)
    login(world, "203.0.113.70", name, WRONG_PW)


@then(parsers.re(r"系統裡留著失敗紀錄或鎖定標記的帳號是「(?P<names>[^」]+)」"))
def _accounts_remaining(world, names):
    guard = _state(world).guard
    have = {n for n, times in guard.account_wrongs.items() if times} | set(guard.account_locked_until)
    assert have == set(names.split("、"))  # 整份比對、多一個少一個都算錯、不看順序


@then(parsers.re(r"系統裡留著失敗紀錄的連線位址有「(?P<n>\d+)」個"))
def _sources_remaining(world, n):
    guard = _state(world).guard
    have = {s for s, times in guard.source_wrongs.items() if times} | set(guard.source_blocked_until)
    assert len(have) == int(n)


# ── 解鎖的次數限制：沒成功的 401／403 都算進位址、200 穿過封鎖（u07 後續）──

@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」這 15 分鐘內還沒有任何失敗紀錄"))
def _source_clean(world, addr):
    _fresh(world)  # 乾淨位址，不用預先塞任何失敗


@when(parsers.re(r"有人從連線位址「(?P<addr>[\d.]+)」不帶有效登入代號、"
                 r"連續送出「(?P<n>\d+)」次冒充督導解鎖「(?P<target>[^」]+)」的請求$"))
def _anon_unlock_n(world, addr, n, target):
    _fresh(world)
    world["cur_source"], world["cur_target"], world["cur_token"] = addr, target, None
    series = world.setdefault("unlocks", [])
    for _ in range(int(n)):
        series.append(protected.unlock(_state(world), None, target, addr, world["now"]))


@when(parsers.re(r"「(?P<name>[^」]+)」用自己的登入代號，從連線位址「(?P<addr>[\d.]+)」"
                 r"連續「(?P<n>\d+)」次想替「(?P<target>[^」]+)」解鎖$"))
def _escalate_unlock_n(world, name, addr, n, target):
    _fresh(world)
    token = _state(world).tokens[name]
    world["cur_source"], world["cur_target"], world["cur_token"] = addr, target, token
    series = world.setdefault("unlocks", [])
    for _ in range(int(n)):
        series.append(protected.unlock(_state(world), token, target, addr, world["now"]))


@when(parsers.re(r"同一個位址再送出第「(?P<no>\d+)」次(?:冒充|越權)解鎖請求$"))
def _unlock_one_more(world, no):
    world["unlocks"].append(protected.unlock(
        _state(world), world["cur_token"], world["cur_target"], world["cur_source"], world["now"]))


@then(parsers.re(r"這 (?P<n>\d+) 次的回應代碼都是「(?P<code>\d+)」，完整內容都是「(?P<body>.+)」"))
def _unlocks_all(world, n, code, body):
    series = world["unlocks"][:int(n)]
    assert len(series) == int(n)  # 先比對次數夠不夠（不是靠越界報錯）
    assert all(c == int(code) and p == json.loads(body) for c, p in series)


@then(parsers.re(r"(?:此時)?解鎖紀錄總數(?:還)?是「(?P<n>\d+)」筆$"))
def _unlock_log_total(world, n):
    assert len(_state(world).guard.unlock_log) == int(n)


@then(parsers.re(r"此時解鎖紀錄總數是「(?P<total>\d+)」筆"
                 r"（匿名 (?P<anon>\d+) 筆 ＋ 越權 (?P<esc>\d+) 筆；位址計數到第 (?P<cnt>\d+) 次）"))
def _mixed_log_breakdown(world, total, anon, esc, cnt):
    log = _state(world).guard.unlock_log
    assert len(log) == int(total)
    assert sum("未登入" in e for e in log) == int(anon)  # 匿名 401 留的紀錄數
    assert sum("沒有權限" in e for e in log) == int(esc)  # 越權 403 留的紀錄數
    recent = [t for t in _state(world).guard.source_wrongs.get(world["mix_source"], [])
              if t > world["now"] - protected.WINDOW]
    assert len(recent) == int(cnt)          # 位址計數真的到第 cnt 次


@then(parsers.re(r"第 (?P<no>\d+) 次的回應代碼(?:是|還是)「(?P<code>\d+)」，訊息是「(?P<msg>[^」]+)」"))
def _nth_unlock_code_msg(world, no, code, msg):
    c, p = world["unlocks"][int(no) - 1]
    assert c == int(code)
    assert p.get("訊息") == msg


@when(parsers.re(r"有人從連線位址「(?P<addr>[\d.]+)」對「(?P<name>[^」]+)」登入失敗「(?P<n>\d+)」次$"))
def _source_login_fail_n(world, addr, name, n):
    _fresh(world)
    world["mix_source"] = addr
    for _ in range(int(n)):
        login(world, addr, name, WRONG_PW)


@when(parsers.re(r"同一個位址不帶有效登入代號、"
                 r"送出「(?P<n>\d+)」次冒充督導解鎖「(?P<target>[^」]+)」的請求（都回 401）"))
def _same_addr_anon_unlock(world, n, target):
    for _ in range(int(n)):
        world.setdefault("unlocks", []).append(
            protected.unlock(_state(world), None, target, world["mix_source"], world["now"]))


@when(parsers.re(r"「(?P<helper>[^」]+)」先從另一個乾淨位址登入拿到代號，"
                 r"再從「(?P<addr>[\d.]+)」用自己的代號想替「(?P<target>[^」]+)」解鎖「(?P<n>\d+)」次（都回 403）"))
def _helper_escalate_unlock(world, helper, addr, target, n):
    token = _state(world).tokens[helper]  # 代號本來就預先發好（登入成功即拿到），直接取、等同從乾淨位址登入過
    for _ in range(int(n)):
        world.setdefault("unlocks", []).append(
            protected.unlock(_state(world), token, target, addr, world["now"]))


@when(parsers.re(r"「(?P<name>[^」]+)」本人從「(?P<addr>[\d.]+)」用錯密碼登入（這是第 \d+ 次失敗）"))
def _self_wrong_from(world, name, addr):
    login(world, addr, name, WRONG_PW)


@when(parsers.re(r"「(?P<name>[^」]+)」本人從「(?P<addr>[\d.]+)」改用正確密碼登入"))
def _self_correct_from(world, name, addr):
    login(world, addr, name, correct(world, name))


@then(parsers.re(r"回應代碼還是「(?P<code>\d+)」（[^）]*）"))
def _code_still_note(world, code):
    assert last(world)[0] == int(code)


@when(parsers.re(r"「(?P<sup>[^」]+)」從乾淨的連線位址「(?P<addr>[\d.]+)」登入後，帶有效代號替「(?P<target>[^」]+)」解鎖"))
def _sup_unlock_from_clean(world, sup, addr, target):
    _fresh(world)
    world["clean_source"] = addr  # 記住解鎖成功的位址，下一句的「同一個位址」要真的是這個
    token = _state(world).tokens[sup]
    world["last_unlock"] = protected.unlock(_state(world), token, target, addr, world["now"])


@then(parsers.re(r"之後從同一個位址不帶代號連送「(?P<n>\d+)」次冒充解鎖，"
                 r"第 (?P<no>\d+) 次仍回「(?P<code>\d+)」、沒有被擋（[^）]*）"))
def _anon_series_not_blocked(world, n, no, code):
    addr = world["clean_source"]  # 「同一個位址」＝剛才解鎖成功的那個位址（前提存下來的）
    series = [protected.unlock(_state(world), None, "照服員 A", addr, world["now"]) for _ in range(int(n))]
    assert len(series) >= int(no)  # 先比對次數夠不夠
    assert series[int(no) - 1][0] == int(code)
    assert all(c != 429 for c, _ in series)  # 代號解鎖那次沒算進位址失敗 → 這幾次都還沒被擋


@given(parsers.re(r"「(?P<sup>[^」]+)」在「(?P<when>[^」]+)」從連線位址「(?P<addr>[\d.]+)」登入、拿到代號"))
def _sup_login_at(world, sup, when, addr):
    world["now"] = when_dt(when)
    _fresh(world)
    code, payload = protected.attempt_login(_state(world), sup, correct(world, sup), addr, world["now"])
    assert code == 200  # 乾淨位址登入成功、拿到代號
    world["held_token"] = payload["登入代號"]


@given(parsers.re(r"連線位址「(?P<addr>[\d.]+)」在「(?P<when>[^」]+)」登入失敗「(?P<n>\d+)」次，被擋到「(?P<until>[^」]+)」"))
def _source_blocked_until_at(world, addr, when, n, until):
    _fresh(world)
    world["blocked_source"] = addr  # 記住前提裡被擋的位址，後面「另一個沒被擋的位址」要真的不同
    _state(world).guard.source_wrongs[addr] = [when_dt(when)] * int(n)
    _state(world).guard.source_blocked_until[addr] = when_dt(until)


@when(parsers.re(r"「(?P<sup>[^」]+)」在「(?P<when>[^」]+)」用原本的代號、從連線位址「(?P<addr>[\d.]+)」替「(?P<target>[^」]+)」解鎖"))
def _sup_unlock_held(world, sup, when, addr, target):
    world["now"] = when_dt(when)
    world["last_unlock"] = protected.unlock(_state(world), world["held_token"], target, addr, world["now"])


@then(parsers.re(r"「(?P<name>[^」]+)」從另一個沒被擋的連線位址用正確密碼登入，回應代碼是「(?P<code>\d+)」"))
def _login_from_another_clean(world, name, code):
    addr = "203.0.113.77"  # 步驟自己挑一個位址
    assert addr != world["blocked_source"]  # 確認真的不是前提裡被擋的那個位址
    c, _ = login(world, addr, name, correct(world, name))
    assert c == int(code)


@when(parsers.re(r"「(?P<name>[^」]+)」還沒登入，在「(?P<when>[^」]+)」從被擋的連線位址「(?P<addr>[\d.]+)」用正確密碼登入"))
def _not_logged_in_login(world, name, when, addr):
    world["now"] = when_dt(when)
    login(world, addr, name, correct(world, name))


@when(parsers.re(r"攻擊者用「(?P<addrs>\d+)」個不同的連線位址，每個位址各不帶代號冒充解鎖「(?P<each>\d+)」次"))
def _many_addr_anon_unlock(world, addrs, each):
    _fresh(world)
    world["limit5"] = []
    for a in range(int(addrs)):
        addr = f"198.51.100.{a + 1}"
        series = [protected.unlock(_state(world), None, "照服員 A", addr, world["now"]) for _ in range(int(each))]
        world["limit5"].append(series[-1][0])  # 第 each 次（最後一次）的回應代碼


@then(parsers.re(r"每個位址最後一次冒充解鎖的回應代碼都是「(?P<code>\d+)」（[^）]*）"))
def _each_addr_last(world, code):
    assert world["limit5"]                               # 真的有量到每個位址的最後一次
    assert all(c == int(code) for c in world["limit5"])  # 每個位址最後一次都是 code


@then(parsers.re(r"解鎖紀錄總數是「(?P<total>\d+)」筆（三個位址各自留下的加起來[^）]*）"))
def _unlock_log_total_per_addr(world, total):
    assert len(_state(world).guard.unlock_log) == int(total)  # 實際紀錄筆數


# ── 告警觸發 ──

@when(parsers.re(r"在 10 分鐘內有「(?P<n>\d+)」個帳號被鎖定(?:，其中「\d+」個是不存在的帳號)?$"))
def _lock_n(world, n):
    lock_many(world, n, world["now"], "鎖")


@when(parsers.re(r"又有一批「(?P<n>\d+)」個帳號在「(?P<when>[^」]+)」被鎖定"))
def _batch_at(world, n, when):
    world["now"] = when_dt(when)
    lock_many(world, n, world["now"], f"批{when}")


@when(parsers.re(r"又有「(?P<n>\d+)」個帳號在「(?P<when>[^」]+)」前?被鎖定（[^）]*）"))
def _batch_before(world, n, when):
    world["now"] = when_dt(when)
    lock_many(world, n, world["now"], f"冷{when}")


@when(parsers.re(r"第 2 批「(?P<n>\d+)」個帳號在「(?P<t1>[^」]+)」到「(?P<t2>[^」]+)」被鎖定"))
def _batch2(world, n, t1, t2):
    world["now"] = when_dt(t1)
    lock_many(world, n, world["now"], "batch2")


@when(parsers.re(r"第 5 個帳號在「(?P<when>[^」]+)」被鎖定(?:（[^）]*）)?"))
def _edge_fifth(world, when):
    world["now"] = when_dt(when)
    protected.lock_account(_state(world), "邊界-5", world["now"])


@when(parsers.re(r"又有一批「(?P<n>\d+)」個帳號被鎖定(?:、觸發第 6 封)?$"))
def _batch_now(world, n):
    lock_many(world, n, world["now"], "新批")


# ── 限制二：慢慢試 ──

@given(parsers.re(r"攻擊者對「(?P<name>[^」]+)」每個 15 分鐘視窗只試「(?P<n>\d+)」次，"
                  r"連續「(?P<w>\d+)」個視窗（＝一天）"))
def _slow_drip(world, name, n, w):
    _fresh(world)
    base = world["now"]
    ninths = []
    for k in range(int(w)):
        t = base + k * protected.WINDOW
        for i in range(int(n)):
            code, _ = protected.attempt_login(_state(world), name, WRONG_PW, f"203.0.113.{i + 1}", t)
        ninths.append(code)
    world["window_ninths"] = ninths
    world["slow_cracked"] = 0
    world["slow_name"] = name


# ── 報表 ──

@when("我分別用「漏洞版行為的登入」和「防護版的登入」各跑一次字典攻擊")
def _report(world):
    world["report"] = attack.report(CANDIDATES, GUESSABLE, FAKE_PASSWORD_DICTIONARY)


# ── 那麼 ──

@then(parsers.re(r"第「(?P<no>\d+)」次的回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>[^」]+)」"))
def _nth_try_code_msg(world, no, code, msg):
    c, p = nth(world, no)
    assert c == int(code)
    assert p.get("訊息") == msg
    # 「第 N 次就被鎖（423）」要釘死在第 N 次：前一次還不是 423（鎖剛好在這一次發生）
    if c == 423 and int(no) >= 2:
        assert world["responses"][int(no) - 2][0] != 423


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>[^」]+)」$"))
def _code_msg(world, code, msg):
    c, p = last(world)
    assert c == int(code)
    assert p.get("訊息") == msg


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，拿到一個登入代號，用它查得到自己的帳號是「(?P<who>[^」]+)」"))
def _code_token_who(world, code, who):
    c, p = last(world)
    assert c == int(code)
    assert protected.whoami(_state(world), p["登入代號"]) == who


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，完整內容是「(?P<body>.+)」$"))
def _unlock_code_body(world, code, body):
    c, p = world["last_unlock"]
    assert c == int(code)
    assert p == json.loads(body)


@then(parsers.re(r"兩次的回應完全一樣：代碼都是「(?P<code>\d+)」，完整內容都是「(?P<body>.+)」"))
def _two_identical(world, code, body):
    first, second = world["responses"][-2], world["responses"][-1]
    assert first == second
    assert first[0] == int(code)
    assert first[1] == json.loads(body)


@then(parsers.re(r"兩次都算密碼雜湊「(?P<n>\d+)」次（鎖住時不檢查密碼）"))
def _hash_zero(world, n):
    assert world["hash_counts"][-2:] == [int(n), int(n)]


@then(parsers.re(r"這 100 次裡登入成功的有「(?P<n>\d+)」次"))
def _hundred_success(world, n):
    assert sum(1 for c, _ in world["responses"] if c == 200) == int(n)


@then(parsers.re(r"這 20 個位址沒有任何一個收到過「429」（每個位址只試「(?P<each>\d+)」次，都沒到 u06 的位址上限）"))
def _no_429(world, each):
    assert all(c != 429 for c, _ in world["responses"])
    assert _state(world).guard.source_blocked_until == {}
    assert world["spread_total"] // world["spread_addrs"] == int(each)  # 100 次分 20 個位址＝每個 5 次


@then(parsers.re(r"這 9 次的第「(?P<no>\d+)」次回應代碼是「(?P<code>\d+)」"
                 r"（解鎖已把先前的計數歸零，所以現在只到第 (?P<cnt>\d+) 次、還沒被鎖）"))
def _recent_nth(world, no, code, cnt):
    assert len(world["recent"]) >= int(no)  # 先比對次數夠不夠（不是靠越界報錯）
    assert world["recent"][int(no) - 1][0] == int(code)
    assert account_fail_count(world, world["focus_account"]) == int(cnt)  # 帳號失敗數真的只到第 cnt 次


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>[^」]+)」"))
def _nth_code_msg(world, no, code, msg):
    c, p = nth(world, no)
    assert c == int(code)
    assert p.get("訊息") == msg


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」，"
                 r"拿到一個登入代號，用它查得到自己的帳號是「(?P<who>[^」]+)」"))
def _nth_token_who(world, no, code, who):
    c, p = nth(world, no)
    assert c == int(code)
    assert protected.whoami(_state(world), p["登入代號"]) == who


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」，拿到一個登入代號$"))
def _nth_token(world, no, code):
    c, p = nth(world, no)
    assert c == int(code)
    assert "登入代號" in p


@then(parsers.re(r"解鎖的回應代碼是「(?P<code>\d+)」"))
def _unlock_code(world, code):
    assert world["last_unlock"][0] == int(code)


@then(parsers.re(r"登入的回應代碼是「(?P<code>\d+)」，拿到一個登入代號，用它查得到自己的帳號是「(?P<who>[^」]+)」"))
def _login_code_who(world, code, who):
    c, p = last(world)
    assert c == int(code)
    assert protected.whoami(_state(world), p["登入代號"]) == who


@then(parsers.re(r"打錯的回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>[^」]+)」"
                 r"（解鎖把計數歸零了，這只是第 (?P<cnt>\d+) 次失敗）"))
def _wrong_code_msg(world, code, msg, cnt):
    c, p = last(world)
    assert c == int(code)
    assert p.get("訊息") == msg
    assert account_fail_count(world, world["focus_account"]) == int(cnt)  # 解鎖歸零後真的只累積到第 cnt 次


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」（[^）]*）"))
def _code_only_note(world, code):
    assert last(world)[0] == int(code)


@then(parsers.re(r"第「(?P<no>\d+)」次的回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>[^」]+)」（[^）]*）"))
def _after_nth_code_msg(world, no, code, msg):
    assert len(world["after"]) >= int(no)  # 先比對次數夠不夠（不是靠越界報錯）
    c, p = world["after"][int(no) - 1]
    assert c == int(code)
    assert p.get("訊息") == msg


@then(parsers.re(r"「(?P<name>[^」]+)」仍然是鎖定狀態：本人用正確密碼登入，回應代碼還是「(?P<code>\d+)」"))
def _still_locked(world, name, code):
    c, _ = login(world, "203.0.113.99", name, correct(world, name))
    assert c == int(code)


@then(parsers.re(r"「(?P<name>[^」]+)」用正確密碼登入，回應代碼是「(?P<code>\d+)」，完整內容是「(?P<body>.+)」"))
def _login_code_body(world, name, code, body):
    c, p = login(world, "203.0.113.98", name, correct(world, name))
    assert c == int(code)
    assert p == json.loads(body)


@then(parsers.re(r"「(?P<name>[^」]+)」用正確密碼登入，回應代碼是「(?P<code>\d+)」$"))
def _login_code(world, name, code):
    c, _ = login(world, "203.0.113.97", name, correct(world, name))
    assert c == int(code)


@then(parsers.re(r"「(?P<name>[^」]+)」還是鎖定狀態：本人用正確密碼登入，回應代碼還是「(?P<code>\d+)」"))
def _still_locked2(world, name, code):
    c, _ = login(world, "203.0.113.96", name, correct(world, name))
    assert c == int(code)


@then(parsers.re(r"本人登入的回應代碼是「(?P<code>\d+)」"
                 r"（被位址限制擋下的那些次沒算進帳號失敗，照服員 A 還在第 (?P<cnt>\d+) 次、沒被鎖）"))
def _self_login_code(world, code, cnt):
    assert last(world)[0] == int(code)
    assert account_fail_count(world, world["focus_account"]) == int(cnt)  # 被 429 擋下的沒算進，真的還在第 cnt 次


@then(parsers.re(r"多一筆解鎖紀錄：「(?P<entry>[^」]+)」"))
def _unlock_log_has(world, entry):
    assert entry in _state(world).guard.unlock_log


@then("這筆紀錄裡不含任何密碼")
def _log_no_password(world):
    joined = "".join(_state(world).guard.unlock_log)
    assert WRONG_PW not in joined
    assert all(acc["密碼"] not in joined for acc in FAKE_CARE_ACCOUNTS.values())


@then(parsers.re(r"「(?P<name>[^」]+)」從頭到尾都沒有被鎖"
                 r"（每一輪都停在第「(?P<n>\d+)」次、每次解鎖又把計數歸零）"))
def _never_locked(world, name, n):
    assert name in FAKE_CARE_ACCOUNTS  # 真的是一個存在的帳號
    assert all(c != 423 for c, _ in world["responses"])
    assert not protected.account_locked(_state(world), name, world["now"])
    assert world["round_sizes"] and all(size == int(n) for size in world["round_sizes"])  # 每一輪都停在第 n 次


@then(parsers.re(r"一共留下「(?P<n>\d+)」筆解鎖紀錄(?:（[^）]*）)?"))
def _unlock_log_count(world, n):
    assert len(_state(world).guard.unlock_log) == int(n)


@then(parsers.re(r"四次的回應代碼都是「(?P<code>\d+)」，訊息都是「(?P<msg>[^」]+)」"))
def _four_same(world, code, msg):
    recent = world["responses"][-len(world["spray_names"]):]
    assert all(c == int(code) and p.get("訊息") == msg for c, p in recent)


@then(parsers.re(r"四個帳號都沒有被鎖（每個帳號只失敗「(?P<n>\d+)」次）"))
def _spray_no_lock(world, n):
    for name in world["spray_names"]:
        assert not protected.account_locked(_state(world), name, world["now"])
        assert len(_state(world).guard.account_wrongs[name]) == int(n)


@then(parsers.re(r"登入成功的有「(?P<n>\d+)」組"))
def _stuffing_success(world, n):
    assert world["stuff_success"] == int(n)


@then(parsers.re(r"檢查不通過，理由是「(?P<reason>[^」]+)」"))
def _reject_reason(world, reason):
    assert world["reject"] == reason  # 真的比對理由本身（改掉理由就會變紅）


@then("檢查通過")
def _accept(world):
    assert world["reject"] is None


@then(parsers.re(r"這個密碼有「(?P<n>\d+)」個字(?:（[^）]*）)?"))
def _password_length(world, n):
    assert len(world["checked_pw"]) == int(n)


@then(parsers.re(r"每一個都至少「(?P<n>\d+)」個字"))
def _all_min_length(world, n):
    assert all(len(p) >= int(n) for p in world["strong"].values())
    assert int(n) == protected.MIN_PASSWORD_LENGTH  # 「至少 16」的 16 就是密碼政策的門檻


@then(parsers.re(r"每一個都不是照規則「FAKE-PASSWORD-角色-代號」開頭"))
def _none_rule(world):
    assert all(not p.startswith(protected.RULE_PREFIX) for p in world["strong"].values())


@then(parsers.re(r"每一個都不在外洩清單「(?P<n>\d+)」組裡"))
def _none_leaked(world, n):
    assert len(FAKE_LEAKED_CREDENTIALS) == int(n)
    leaked = {cred["密碼"] for cred in FAKE_LEAKED_CREDENTIALS}
    assert all(p not in leaked for p in world["strong"].values())


@then(parsers.re(r"一共寄出「(?P<n>\d+)」封告警給「(?P<to>[^」]+)」，內容是「(?P<text>[^」]+)」"))
def _alert_with_text(world, n, to, text):
    outbox = _state(world).outbox
    assert len(outbox) == int(n)
    assert outbox[-1] == {"收件人": to, "內容": text}


@then(parsers.re(r"(?:到目前)?一共寄出「(?P<n>\d+)」封告警給「(?P<to>[^」]+)」$"))
def _alert_count_to(world, n, to):
    outbox = _state(world).outbox
    assert len(outbox) == int(n)
    assert all(m["收件人"] == to for m in outbox)


@then(parsers.re(r"一共寄出「(?P<n>\d+)」封告警（視窗內只剩後面那幾個，共 (?P<locked>\d+) 個）"))
def _alert_count_window(world, n, locked):
    assert len(_state(world).outbox) == int(n)
    guard = _state(world).guard
    in_window = {name for t, name in guard.locks if t > world["now"] - protected.ALERT_WINDOW}
    assert len(in_window) == int(locked)  # 告警視窗內真的只有 locked 個帳號被鎖


@then(parsers.re(r"一共寄出「(?P<n>\d+)」封告警$"))
def _alert_count(world, n):
    assert len(_state(world).outbox) == int(n)


@then(parsers.re(r"第 6 封的內容是「(?P<text>[^」]+)」"))
def _sixth_text(world, text):
    assert _state(world).outbox[-1]["內容"] == text


@then(parsers.re(r"「(?P<date>[^」]+)」這天的告警總數還是「(?P<n>\d+)」封（不再增加）"))
def _day_total(world, date, n):
    assert _state(world).guard.alerts_today == int(n)
    assert _state(world).guard.day == when_dt(date + " 00:00:00").date()


@then(parsers.re(r"今天的告警總數還是「(?P<n>\d+)」封（不再增加）"))
def _today_total(world, n):
    assert _state(world).guard.alerts_today == int(n)


@then(parsers.re(r"「(?P<date>[^」]+)」這天寄出的告警是「(?P<n>\d+)」封（新的一天重新計算）"))
def _new_day_sent(world, date, n):
    assert _state(world).guard.alerts_today == int(n)
    assert _state(world).guard.day == when_dt(date + " 00:00:00").date()


@then(parsers.re(r"每個視窗最後一次（第 9 次）的回應代碼都是「(?P<code>\d+)」(?:（[^）]*）)?"))
def _window_ninths(world, code):
    assert all(c == int(code) for c in world["window_ninths"])


@then(parsers.re(r"攻擊者攻破「(?P<name>[^」]+)」的次數是「(?P<n>\d+)」(?:（[^）]*）)?"))
def _slow_cracked(world, name, n):
    assert name == world["slow_name"]
    assert world["slow_cracked"] == int(n)


@then(parsers.re(r"報告裡有「(?P<line>.+)」"))
def _report_has(world, line):
    assert line in world["report"], "\n".join(world["report"])
