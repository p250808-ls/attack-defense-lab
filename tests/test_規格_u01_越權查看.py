"""把 specs/u01_越權查看.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

每個場景都啟動一個全新的防護版（改過的紀錄不會影響下一個場景）。
"""
import secrets

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_CARE_RECORDS
from app.safety.localhost import safe_client
from app.units.u01_idor import protected
from app.units.u01_idor.attack import LOGIN_HEADER, attack_client, count_others, main
from tests.lab_server import serve

scenarios("../specs/u01_越權查看.feature")



def records_of(caregiver: str) -> list[dict]:
    return sorted((r for r in FAKE_CARE_RECORDS if r["照服員"] == caregiver), key=lambda r: r["日期"])


B_FIRST = records_of("照服員 B")[0]["編號"]


@pytest.fixture
def lab():
    """全新的防護版，每個帳號都用自己的帳號密碼登入一次，記下拿到的登入代號。"""
    app = protected.create_app()
    with serve(app) as url, safe_client(url) as client:
        tokens = {}
        for name, account in FAKE_CARE_ACCOUNTS.items():
            response = client.post("/login", json={"帳號": name, "密碼": account["密碼"]})
            assert response.status_code == 200, response.text
            tokens[name] = response.json()["登入代號"]
        yield {"url": url, "app": app, "tokens": tokens}


@pytest.fixture
def world():
    return {}


def call(lab, who: str | None, method: str, path: str, **kwargs):
    headers = {LOGIN_HEADER: lab["tokens"][who]} if who else {}
    with safe_client(lab["url"]) as client:
        return client.request(method, path, headers=headers, **kwargs)


def listed(lab, who: str, **params) -> list[dict]:
    response = call(lab, who, "GET", "/records", params=params)
    assert response.status_code == 200, response.text
    return response.json()


# ── 假設 ──

@given(parsers.re(r"(?P<who>.+?)\s*已經登入防護版"))
def _login(world, who):
    assert who in FAKE_CARE_ACCOUNTS
    world["who"] = who


# ── 當 ──

@when(parsers.re(r"(?P<who>.+?)\s*用照服員 B 的紀錄編號打開紀錄"))
def _open_victim(world, lab, who):
    assert who == world["who"], f"規格說「{who}」打開，但登入的是「{world['who']}」"
    world["response"] = call(lab, world["who"], "GET", f"/records/{B_FIRST}")


@when("照服員 A 用攻擊腳本把紀錄編號從 1 試到 100")
def _sweep(world, lab):
    with attack_client(lab["url"]) as client:
        world["stolen"] = count_others(client, 1, 100)


@when(parsers.re(r"照服員 A 打開「(?P<which>.+)」"))
def _open_which(world, lab, which):
    record_id = {"照服員 B 的紀錄": B_FIRST, "不存在的紀錄": secrets.token_urlsafe(16), "編號 1 的紀錄": "1"}[which]
    world["response"] = call(lab, "照服員 A", "GET", f"/records/{record_id}")


@when("照服員 A 分別打開照服員 B 的紀錄和不存在的紀錄")
def _open_both(world, lab):
    world["pair"] = [call(lab, "照服員 A", "GET", f"/records/{rid}") for rid in (B_FIRST, secrets.token_urlsafe(16))]


@when("照服員 A 打開自己的紀錄列表")
def _my_list(world, lab):
    world["list"] = listed(lab, "照服員 A")


@when("照服員 A 打開紀錄列表，篩選條件指定照服員 B")
def _filtered(world, lab):
    world["list"] = listed(lab, "照服員 A", caregiver="照服員 B")


@when(parsers.re(r"照服員 A 用照服員 B 的紀錄編號把內容改成「(?P<content>.+)」"))
def _tamper(world, lab, content):
    world["response"] = call(lab, "照服員 A", "PUT", f"/records/{B_FIRST}", json={"內容": content})


@when("照服員 A 用照服員 B 的紀錄編號刪除紀錄")
def _remove(world, lab):
    world["response"] = call(lab, "照服員 A", "DELETE", f"/records/{B_FIRST}")


@when(parsers.re(r"照服員 A 用猜的照服員 B 登入代號「(?P<guess>.+)」打開照服員 B 的紀錄"))
def _guess_login(world, lab, guess):
    with safe_client(lab["url"]) as client:
        world["response"] = client.get(f"/records/{B_FIRST}", headers={LOGIN_HEADER: guess})


@when(parsers.re(r"甲據點督導用照服員 B 的紀錄編號把內容改成「(?P<content>.+)」"))
def _supervisor_edit(world, lab, content):
    assert world["who"] == "甲據點督導"
    world["response"] = call(lab, "甲據點督導", "PUT", f"/records/{B_FIRST}", json={"內容": content})


@when("照服員 A 刪除自己的第一筆紀錄")
def _delete_own(world, lab):
    own = listed(lab, "照服員 A")[0]["編號"]
    world["response"] = call(lab, "照服員 A", "DELETE", f"/records/{own}")


@then(parsers.re(r"照服員 A 仍有「(?P<count>\d+)」筆紀錄"))
def _own_count(world, lab, count):
    assert len(listed(lab, "照服員 A")) == int(count)


@when("檢查防護版所有紀錄的編號")
def _all_ids(world, lab):
    world["ids"] = list(lab["app"].state.store)


@when(parsers.re(r"照服員 A 把自己第一筆紀錄的內容改成「(?P<content>.+)」"))
def _edit_own(world, lab, content):
    world["own"] = listed(lab, "照服員 A")[0]["編號"]
    response = call(lab, "照服員 A", "PUT", f"/records/{world['own']}", json={"內容": content})
    assert response.status_code == 200, response.text


@when("沒有登入的人用照服員 A 的紀錄編號打開紀錄")
def _anonymous(world, lab):
    world["response"] = call(lab, None, "GET", f"/records/{records_of('照服員 A')[0]['編號']}")


@when("執行越權查看的攻擊腳本，目標是防護版")
def _run_script(world, lab):
    world["lines"] = []
    world["code"] = main(["--target", lab["url"]], out=world["lines"].append)


# ── 那麼 ──

@then(parsers.re(r"系統回應「(?P<message>.+)」"))
def _message(world, message):
    assert world["response"].json().get("訊息") == message, world["response"].text


@then(parsers.re(r"照服員 A 沒有看到「(?P<case>.+)」的資料"))
def _not_seen(world, case):
    assert case not in world["response"].text


@then(parsers.re(r"偷看到別人的紀錄「(?P<count>\d+)」筆"))
def _stolen(world, count):
    assert world["stolen"] == int(count)


@then(parsers.re(r"回應代碼是「(?P<status>\d+)」，訊息是「(?P<message>.+)」"))
def _status_message(world, status, message):
    response = world["response"]
    assert response.status_code == int(status), response.text
    assert response.json() == {"訊息": message}


@then("兩次的回應完全相同")
def _same(world):
    first, second = world["pair"]
    assert first.status_code == second.status_code
    assert first.content == second.content
    assert {k: v for k, v in first.headers.items() if k != "date"} == {
        k: v for k, v in second.headers.items() if k != "date"}


@then(parsers.re(r"列表裡沒有「(?P<case>.+)」的紀錄"))
def _not_listed(world, case):
    assert all(r["個案"] != case for r in world["list"])


@then(parsers.re(r"列表有「(?P<count>\d+)」筆紀錄，個案都是「(?P<case>.+)」"))
def _listed_cases(world, count, case):
    assert len(world["list"]) == int(count)
    assert all(r["個案"] == case for r in world["list"])


@then(parsers.re(r"列表有「(?P<count>\d+)」筆紀錄"))
def _listed_count(world, count):
    assert len(world["list"]) == int(count)


@then("照服員 B 的紀錄內容完全沒變")
def _victim_untouched(world, lab):
    assert listed(lab, "照服員 B") == [protected.show(r) for r in records_of("照服員 B")]


@then(parsers.re(r"照服員 B 第一筆紀錄的內容仍是「(?P<content>.+)」"))
def _victim_first(world, lab, content):
    assert listed(lab, "照服員 B")[0]["內容"] == content


@then(parsers.re(r"照服員 B 仍有「(?P<count>\d+)」筆紀錄"))
def _victim_count(world, lab, count):
    assert len(listed(lab, "照服員 B")) == int(count)


@then("沒有任何一個編號是純數字")
def _not_numeric(world):
    assert world["ids"] and not any(rid.isdigit() for rid in world["ids"])


@then(parsers.re(r"每個編號至少「(?P<length>\d+)」個字"))
def _long_ids(world, length):
    assert min(len(rid) for rid in world["ids"]) >= int(length)


@then(parsers.re(r"照服員 A 打開列表裡的每一筆，都看得到「(?P<case>.+)」的紀錄內容"))
def _open_each(world, lab, case):
    for record in world["list"]:
        response = call(lab, "照服員 A", "GET", f"/records/{record['編號']}")
        assert response.status_code == 200 and response.json()["個案"] == case, response.text


@then(parsers.re(r"再打開這筆紀錄，內容是「(?P<content>.+)」"))
def _reopened(world, lab, content):
    assert call(lab, "照服員 A", "GET", f"/records/{world['own']}").json()["內容"] == content


@then(parsers.re(r"看到「(?P<case>.+)」的紀錄內容"))
def _seen(world, case):
    response = world["response"]
    assert response.status_code == 200 and response.json()["個案"] == case, response.text


@then(parsers.re(r"腳本報告「(?P<line>.+)」"))
def _reported(world, line):
    assert world["code"] == 0
    assert line in world["lines"], "\n".join(world["lines"])
