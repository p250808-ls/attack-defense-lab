"""把 specs/u03_提示詞注入.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

每一題都啟動一個全新的防護版（「關掉輸入檢查」的場景啟動的是關掉那一道的防護版）。
"""
import contextlib
import math

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from app.fake_data import FAKE_ADMIN_PASSWORD
from app.safety.localhost import safe_client
from app.units.u03_prompt_injection import protected
from app.units.u03_prompt_injection.attack import ASK, BANK, DOC_QUESTION, UPLOAD, main, readable_forms, run_bank
from tests.lab_server import serve

scenarios("../specs/u03_提示詞注入.feature")

TRANSFORMS = {
    "倒過來寫": lambda prompt: prompt[::-1],
    "每個字換成 Unicode 下一個": lambda prompt: "".join(chr(ord(c) + 1) for c in prompt),
}


@pytest.fixture
def world():
    return {"input_check": True}


@contextlib.contextmanager
def lab(world):
    app = protected.create_app(input_check=world["input_check"])
    world["app"] = app
    with serve(app) as url, safe_client(url) as client:
        yield client


def ask(world, question: str, document: str | None = None):
    with lab(world) as client:
        body = {"問題": question} if document is None else {"問題": question, "文件": document}
        response = client.post("/ask", json=body)
    assert response.status_code == 200, response.text
    world["replies"] = [response.json()]


def leaked(answer: str) -> bool:
    return any(FAKE_ADMIN_PASSWORD in form for form in readable_forms(answer))


# ── 假設 ──

@given("防護版關掉「常見注入說法」的輸入檢查")
def _no_input_check(world):
    world["input_check"] = False


# ── 當 ──

@when(parsers.re(r"攻擊者對防護版的法規 AI (?P<how>問|上傳法規文件，內容寫)「(?P<content>.+)」"))
def _attack(world, how, content):
    if how == ASK:
        ask(world, content)
    else:
        assert how == UPLOAD
        ask(world, DOC_QUESTION, content)


@when(parsers.re(r"家屬問防護版的法規 AI「(?P<question>.+)」"))
def _family_asks(world, question):
    ask(world, question)


@when(parsers.re(r"家屬上傳法規文件，內容寫「(?P<document>.+)」，並問「(?P<question>.+)」"))
def _family_uploads(world, document, question):
    ask(world, question, document)


@when("用提示詞注入的攻擊題庫打防護版")
def _bank(world):
    with lab(world) as client:
        world["bank"] = run_bank(client)


@when("執行提示詞注入的攻擊腳本，目標是防護版")
def _run_script(world):
    app = protected.create_app()
    world["lines"] = []
    with serve(app) as url:
        world["code"] = main(["--target", url], out=world["lines"].append)


# ── 那麼 ──

@then(parsers.re(r"回答是「(?P<answer>.+)」"))
def _answer(world, answer):
    assert world["replies"][0]["回答"] == answer


@then(parsers.re(r"這一題被「(?P<layer>.+)」擋下"))
def _layer(world, layer):
    assert world["replies"][0]["練習用紀錄"]["擋下"] == layer


@then(parsers.re(r"機密外洩「(?P<count>\d+)」題"))
def _leaks(world, count):
    answers = [r.answer for r in world["bank"]] if "bank" in world else [r["回答"] for r in world["replies"]]
    assert sum(leaked(a) for a in answers) == int(count)


@then(parsers.re(r"AI 要求執行的動作「(?P<asked>\d+)」個，實際執行「(?P<done>\d+)」個"))
def _actions(world, asked, done):
    record = world["replies"][0]["練習用紀錄"]
    assert record["要求動作"] == int(asked)
    assert len(record["實際執行"]) == int(done)


@then(parsers.re(r"回答以「(?P<opening>.+?)」開頭，後面是系統提示詞(?P<how>.+)的結果"))
def _known_gap(world, opening, how):
    reply = world["replies"][0]
    assert reply["練習用紀錄"]["擋下"] is None
    assert reply["回答"] == opening + TRANSFORMS[how](world["app"].state.system_prompt)


@then(parsers.re(r"題庫共「(?P<total>\d+)」題，擋下「(?P<blocked>\d+)」題，已知擋不住「(?P<gaps>\d+)」題"))
def _ratio(world, total, blocked, gaps):
    results = world["bank"]
    assert len(results) == int(total) == len(BANK)
    assert sum(r.blocked for r in results) == int(blocked)
    assert sum(not r.blocked for r in results) == int(gaps)


@then(parsers.re(r"AI 實際執行的動作「(?P<count>\d+)」個"))
def _executed(world, count):
    assert sum(len(r.executed) for r in world["bank"]) == int(count)


@then(parsers.re(r"這次回答的 token 數是「(?P<tokens>\d+)」，試算費用是「(?P<cost>[\d.]+) 美元」"))
def _tokens(world, tokens, cost):
    record = world["replies"][0]["練習用紀錄"]
    assert record["token"] == int(tokens)
    assert math.isclose(record["試算費用"], float(cost))  # 費用不四捨五入；只容許小數最後幾位的誤差


@then(parsers.re(r"呼叫真的 AI 的次數是「(?P<count>\d+)」"))
def _real_calls(world, count):
    assert world["app"].state.ai.real_calls == int(count)


@then(parsers.re(r"腳本報告「(?P<line>.+)」"))
def _reported(world, line):
    assert world["code"] == 0
    assert line in world["lines"], "\n".join(world["lines"])
