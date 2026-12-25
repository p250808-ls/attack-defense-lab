"""把 specs/u08_權限提升.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

每個場景都啟動一個全新的防護版（改過的帳號狀態不會影響下一個場景）。
"""
import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_SYSTEM_ADMIN
from app.safety.localhost import safe_client
from app.units.u08_privilege_escalation import protected
from app.units.u08_privilege_escalation.attack import LOGIN_HEADER, count_disabled, login_as, main
from tests.lab_server import serve

scenarios("../specs/u08_權限提升.feature")

ALL_PASSWORDS = {
    **{name: a["密碼"] for name, a in FAKE_CARE_ACCOUNTS.items()},
    FAKE_SYSTEM_ADMIN["名稱"]: FAKE_SYSTEM_ADMIN["密碼"],
}


@pytest.fixture
def lab():
    """全新的防護版，每個帳號都用自己的帳號密碼登入一次，記下拿到的登入代號。"""
    app = protected.create_app()
    with serve(app) as url, safe_client(url) as client:
        tokens = {}
        for name, password in ALL_PASSWORDS.items():
            response = client.post("/login", json={"帳號": name, "密碼": password})
            assert response.status_code == 200, response.text
            tokens[name] = response.json()["登入代號"]
        yield {"url": url, "app": app, "tokens": tokens}


@pytest.fixture
def world():
    return {}


def _request(lab, who: str | None, action: str, target: str):
    headers = {LOGIN_HEADER: lab["tokens"][who]} if who else {}
    with safe_client(lab["url"]) as client:
        return client.post(f"/accounts/{action}", json={"帳號": target}, headers=headers)


def status_of(lab, name: str) -> str:
    return lab["app"].state.accounts[name]["狀態"]


# ── 假設 ──

@given(parsers.re(r"(?P<who>.+?)\s*已經登入防護版"))
def _login(world, who):
    assert who in ALL_PASSWORDS, who
    world["who"] = who


@given(parsers.re(r"「(?P<name>.+)」已經被停用"))
def _already_disabled(lab, name):
    lab["app"].state.accounts[name]["狀態"] = protected.INACTIVE


# ── 當 ──

@when(parsers.re(r"(?P<who>.+?)\s*送出停用「(?P<target>[^」]+)」的請求$"))
def _disable(world, lab, who, target):
    if who == "沒有登入的人":
        world["response"] = _request(lab, None, "disable", target)
        return
    assert who == world["who"], f"規格說「{who}」送出，但登入的是「{world['who']}」"
    world["response"] = _request(lab, who, "disable", target)


@when(parsers.re(r"(?P<who>.+?)\s*送出啟用「(?P<target>[^」]+)」的請求$"))
def _enable(world, lab, who, target):
    assert who == world["who"], f"規格說「{who}」送出，但登入的是「{world['who']}」"
    world["response"] = _request(lab, who, "enable", target)


@when(parsers.re(r"照服員 A 直接送出停用「(?P<target>[^」]+)」的請求，不經過畫面按鈕"))
def _disable_direct(world, lab, target):
    world["response"] = _request(lab, "照服員 A", "disable", target)


@when(parsers.re(r"照服員 A 分別送出停用「(?P<first>[^」]+)」和停用「(?P<second>[^」]+)」的請求"))
def _disable_pair(world, lab, first, second):
    world["pair"] = [_request(lab, "照服員 A", "disable", first), _request(lab, "照服員 A", "disable", second)]


@when(parsers.re(r"照服員 A 用攻擊腳本連續嘗試停用「(?P<names>.+)」"))
def _sweep(world, lab, names):
    world["targets"] = tuple(name.strip() for name in names.split("、"))
    with login_as(lab["url"], "照服員 A") as client:
        world["disabled"] = count_disabled(client, world["targets"])


@when("執行權限提升的攻擊腳本，目標是防護版")
def _run_script(world, lab):
    world["lines"] = []
    world["code"] = main(["--target", lab["url"]], out=world["lines"].append)


# ── 那麼 ──

@then(parsers.re(r"回應代碼是「(?P<status>\d+)」，訊息是「(?P<message>.+)」"))
def _status_message(world, status, message):
    response = world["response"]
    assert response.status_code == int(status), response.text
    assert response.json() == {"訊息": message}


@then(parsers.re(r"「(?P<name>.+)」的狀態仍是「(?P<status>.+)」"))
def _status_unchanged(lab, name, status):
    assert status_of(lab, name) == status


@then(parsers.re(r"「(?P<name>.+)」的狀態是「(?P<status>.+)」"))
def _status_is(lab, name, status):
    assert status_of(lab, name) == status


@then("兩次的回應完全相同")
def _same(world):
    first, second = world["pair"]
    assert first.status_code == second.status_code
    assert first.content == second.content
    assert {k: v for k, v in first.headers.items() if k != "date"} == {
        k: v for k, v in second.headers.items() if k != "date"}


@then(parsers.re(r"成功停用「(?P<count>\d+)」個帳號"))
def _disabled_count(world, count):
    assert world["disabled"] == int(count)


@then(parsers.re(r"這些帳號的狀態都仍是「(?P<status>.+)」"))
def _all_unchanged(world, lab, status):
    for name in world["targets"]:
        assert status_of(lab, name) == status


@then(parsers.re(r"腳本報告「(?P<line>.+)」"))
def _reported(world, line):
    assert world["code"] == 0
    assert line in world["lines"], "\n".join(world["lines"])
