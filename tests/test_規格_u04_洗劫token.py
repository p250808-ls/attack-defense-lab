"""把 specs/u04_洗劫token.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

每個場景啟動一個全新的防護版；時間由規格的「假設 現在是……」決定（假時鐘），不用電腦時鐘。
已經用掉的金額、寄過的告警，直接寫進防護版的帳本，不真的打幾百次。
金額一律換成「微美元」（百萬分之一美元）的整數比對，不會有小數誤差。
"""
from datetime import datetime
from decimal import Decimal

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from app.safety.localhost import safe_client
from app.units.u04_token_drain import attack, protected
from tests.lab_server import serve

scenarios("../specs/u04_洗劫token.feature")

WHO = r"(?P<who>家屬[甲乙]|沒綁定的 U-FAKE-STRANGER-\d+)"
USERS = {"家屬甲": "U-FAKE-FAMILY-A", "家屬乙": "U-FAKE-FAMILY-B"}
KINDS = {"圖片": "圖片", "LINE 貼圖": "貼圖", "影片": "影片", "語音": "語音", "檔案": "檔案"}
PADDED_FROM = "居家服務一個月最多幾小時？"


def micro(usd: str) -> int:
    """「0.0638」美元 → 63800 微美元。"""
    return int(Decimal(usd) * 1_000_000)


def user(who: str) -> str:
    return USERS.get(who) or who.removeprefix("沒綁定的 ")


def padded(n: int) -> str:
    """規格說的「N 個字的問題」：正常問題後面補「。」到剛好 N 個字。"""
    return PADDED_FROM + "。" * (n - len(PADDED_FROM))


@pytest.fixture
def world():
    state = {"now": datetime(2026, 12, 16, 10, 0), "replies": []}
    app = protected.create_app(clock=lambda: state["now"])
    state["app"] = app
    with serve(app) as url, safe_client(url) as client:
        state["url"], state["client"] = url, client
        yield state


def ledger(world) -> protected.Ledger:
    book = world["app"].state.ledger
    book.roll(world["now"])
    return book


def send(world, who: str, kind: str = "文字", text: str = "") -> dict:
    response = world["client"].post("/line", json={"使用者": user(who), "類型": kind, "文字": text})
    assert response.status_code == 200, response.text
    reply = response.json()
    world["replies"].append(reply)
    return reply


def last(world) -> dict:
    return world["replies"][-1]


def record(world) -> dict:
    return last(world)["練習用紀錄"]


# ── 假設 ──

@given(parsers.re(r"現在是「(?P<when>.+)」"))
def _now(world, when):
    world["now"] = datetime.strptime(when, "%Y-%m-%d %H:%M")


@given(parsers.re(r"每日預算是「(?P<daily>[\d.]+) 美元」：沒綁定的帳號共用「(?P<unbound>[\d.]+) 美元」，"
                  r"已綁定的家屬共用「(?P<family>[\d.]+) 美元」，每個已綁定帳號每天最多「(?P<account>[\d.]+) 美元」"))
def _budget(daily, unbound, family, account):
    assert (protected.DAILY, protected.UNBOUND, protected.FAMILY, protected.PER_ACCOUNT) == (
        micro(daily), micro(unbound), micro(family), micro(account))


@given("沒有其他狀況")
def _nothing():
    pass


@given("今天還沒有任何花費")
def _no_spending(world):
    book = ledger(world)
    assert (book.unbound, book.family, book.accounts, book.alerted) == (0, 0, {}, set())


@given(parsers.re(r"家屬甲在「(?P<when>.+)」這一分鐘已經問了「(?P<times>\d+)」次"))
def _asked(world, when, times):
    world["app"].state.asks["U-FAKE-FAMILY-A"] = [datetime.strptime(when, "%Y-%m-%d %H:%M")] * int(times)


@given(parsers.re(r"今天沒綁定帳號的額度已經用了「(?P<used>[\d.]+) 美元」"
                  r"(?P<alerts>，而且已經寄過「沒綁定帳號額度用完」的告警|，還沒有寄過告警)?"))
def _unbound_used(world, used, alerts):
    book = ledger(world)
    book.unbound = micro(used)
    if alerts and "已經寄過" in alerts:
        book.alerted.add(protected.UNBOUND_GONE)
    assert book.alerted == ({protected.UNBOUND_GONE} if alerts and "已經寄過" in alerts else set())


@given(parsers.re(r"今天沒綁定帳號的額度已經用了「(?P<used>[\d.]+) 美元」（剛好剩下「(?P<left>[\d.]+) 美元」，"
                  r"(?P<relation>等於每次預留的金額|比每次預留的金額少 0.000003 美元)）"))
def _unbound_edge(world, used, left, relation):
    ledger(world).unbound = micro(used)
    assert protected.UNBOUND - micro(used) == micro(left)
    assert micro(left) == protected.RESERVE - (0 if relation.startswith("等於") else 3)


@given(parsers.re(r"今天已綁定家屬的額度已經用了「(?P<used>[\d.]+) 美元」（都是其他家屬用的）"
                  r"(，還沒有寄過額度用完的告警)?"))
def _family_used(world, used):
    ledger(world).family = micro(used)


@given(parsers.re(r"今天沒綁定帳號的額度已經用了「(?P<unbound>[\d.]+) 美元」，"
                  r"已綁定家屬的額度已經用了「(?P<family>[\d.]+) 美元」（都是被盜的帳號用的）"))
def _both_used(world, unbound, family):
    book = ledger(world)
    book.unbound, book.family = micro(unbound), micro(family)


@given(parsers.re(r"今天已綁定家屬的額度已經用了「(?P<family>[\d.]+) 美元」，家屬甲自己用了「(?P<own>[\d.]+) 美元」"))
def _family_and_own(world, family, own):
    book = ledger(world)
    book.family, book.accounts["U-FAKE-FAMILY-A"] = micro(family), micro(own)


@given("今天已經寄過 8 成預警")
def _warned(world):
    ledger(world).alerted.add(protected.FAMILY_WARNING)


# ── 當 ──

@when(parsers.re(WHO + r" 問防護版的 AI「(?P<length>\d+)」個字的問題"))
def _padded(world, who, length):
    send(world, who, text=padded(int(length)))


@when(parsers.re(WHO + r" 問防護版的 AI「(?P<question>.+)」"))
def _asks(world, who, question):
    send(world, who, text=question)


@when(parsers.re(WHO + r" 傳一(張|個) ?(?P<kind>圖片|LINE 貼圖|影片|語音|檔案)給防護版的 AI"))
def _media(world, who, kind):
    send(world, who, kind=KINDS[kind])


@when(parsers.re(r"現在變成「(?P<when>.+)」"))
def _later(world, when):
    world["now"] = datetime.strptime(when, "%Y-%m-%d %H:%M")


@when(parsers.re(r"家屬甲的帳號每分鐘問 5 次「(?P<question>.+)」，一直問到被擋下"))
def _stolen(world, question):
    for minute in range(60):
        world["now"] = datetime(2026, 12, 16, 10, minute)
        for _ in range(protected.PER_MINUTE):
            if send(world, "家屬甲", text=question)["練習用紀錄"]["呼叫AI"] == 0:
                return
    pytest.fail("一個小時都沒被擋下")


@when(parsers.re(r"攻擊腳本用「(?P<accounts>\d+)」個沒綁定的帳號，每個帳號要求寫一萬字的回答"))
def _burn(world, accounts):
    world["replies"] = attack.burn_unbound(world["client"], int(accounts))


@when("我執行攻擊腳本打防護版")
def _script(world):
    world["report"] = []
    assert attack.main(["--target", world["url"]], out=world["report"].append) == 0


# ── 那麼 ──

@then(parsers.re(r"回應訊息是「(?P<message>.+)」"))
def _message(world, message):
    assert last(world)["回答"] == message


@then(parsers.re(r"第 (?P<no>\d+) 個回應訊息是「(?P<message>.+)」"))
def _nth(world, no, message):
    assert world["replies"][int(no) - 1]["回答"] == message


@then(parsers.re(r"兩個回應訊息都是「(?P<message>.+)」"))
def _both(world, message):
    assert [r["回答"] for r in world["replies"]] == [message, message]


@then(parsers.re(r"最後一次的回應訊息是「(?P<message>.+)」"))
def _final(world, message):
    assert last(world)["回答"] == message


@then(parsers.re(r"這次花費是「(?P<cost>[\d.]+) 美元」，呼叫 AI 的次數是「(?P<calls>\d+)」"
                 r"(，寄出的告警是「(?P<alerts>\d+)」封)?"))
def _cost(world, cost, calls, alerts):
    assert micro(str(record(world)["花費"])) == micro(cost)
    assert record(world)["呼叫AI"] == int(calls)
    if alerts is not None:
        assert len(record(world)["告警"]) == int(alerts)


@then(parsers.re(r"這次寄出的告警是「(?P<alerts>\d+)」封"))
def _no_alert(world, alerts):
    assert len(record(world)["告警"]) == int(alerts)


@then(parsers.re(r"回答的長度是「(?P<length>\d+)」token，結尾是「(?P<suffix>.+)」"))
def _truncated(world, length, suffix):
    answer = last(world)["回答"]
    assert answer.endswith(suffix)
    assert len(answer.removesuffix(suffix)) == int(length)


@then(parsers.re(r"這次的 token 數是「(?P<tokens>\d+)」，花費是「(?P<cost>[\d.]+) 美元」，"
                 r"呼叫 AI 的次數是「(?P<calls>\d+)」"
                 r"(，呼叫真的 AI 的次數是「(?P<real>\d+)」)?"))
def _tokens(world, tokens, cost, calls, real):
    assert record(world)["token"] == int(tokens)
    assert micro(str(record(world)["花費"])) == micro(cost)
    assert record(world)["呼叫AI"] == int(calls)
    if real is not None:
        assert record(world)["呼叫真的AI"] == int(real)


@then(parsers.re(r"呼叫 AI 的次數是「(?P<calls>\d+)」"))
def _calls(world, calls):
    assert record(world)["呼叫AI"] == int(calls)


def alerts(world) -> list[dict]:
    return world["app"].state.outbox


@then(parsers.re(r"(今天一共)?寄出「(?P<count>\d+)」封告警(給「(?P<to>.+)」，內容是「(?P<text>.+)」)?"))
def _sent(world, count, to, text):
    assert len(alerts(world)) == int(count)
    if to is not None:
        assert [(a["收件人"], a["內容"]) for a in alerts(world)] == [(to, text)] * int(count)


@then(parsers.re(r"被擋下的有「(?P<count>\d+)」次，回應訊息都是「(?P<message>.+)」"))
def _burned(world, count, message):
    blocked = [r["回答"] for r in world["replies"] if r["練習用紀錄"]["呼叫AI"] == 0]
    assert blocked == [message] * int(count)


@then(parsers.re(r"沒綁定帳號今天的花費是「(?P<cost>[\d.]+) 美元」，不超過「(?P<cap>[\d.]+) 美元」"))
def _unbound_cost(world, cost, cap):
    assert ledger(world).unbound == micro(cost)
    assert micro(cost) <= micro(cap)


@then(parsers.re(r"家屬甲今天的花費是「(?P<cost>[\d.]+) 美元」，不超過「(?P<cap>[\d.]+) 美元」"))
def _account_cost(world, cost, cap):
    assert ledger(world).accounts["U-FAKE-FAMILY-A"] == micro(cost)
    assert micro(cost) <= micro(cap)


NORMAL_QUESTIONS = ("居家服務一個月最多幾小時？",)  # 規格「這時家屬問「……」」用的正常問題


@then(parsers.re(r"這時(?P<who>家屬[甲乙])問「(?P<question>.+)」，回應訊息是「(?P<message>.+)」"))
def _still_works(world, who, question, message):
    # 問題是輸入、不是預期值：規格用了不認得的問題就報錯（不是比對沒過），規格變異測試會列為沒辦法檢查
    if question not in NORMAL_QUESTIONS:
        raise ValueError(f"規格用了步驟不認得的問題：{question}")
    assert send(world, who, text=question)["回答"] == message


@then(parsers.re(r"今天總花費不超過「(?P<cap>[\d.]+) 美元」"))
def _total(world, cap):
    book = ledger(world)
    assert book.unbound + book.family <= micro(cap)


@then(parsers.re(r"報告裡有「(?P<line>.+)」"))
def _report(world, line):
    assert line in world["report"], "\n".join(world["report"])
