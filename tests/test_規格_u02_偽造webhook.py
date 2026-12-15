"""把 specs/u02_偽造webhook.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

每個場景都啟動一個全新的防護版。「扮演 LINE」的步驟知道頻道密鑰；「攻擊者」的步驟不知道，
只拿得到攔截到的合法通知（內容和簽章）。
"""
import base64
import hashlib
import hmac
import itertools
import json

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from app.fake_data import (
    FAKE_INTERCEPTED_SIGNATURE,
    FAKE_INTERCEPTED_WEBHOOK,
    FAKE_LINE_CHANNEL_KEY,
    FAKE_OTHER_LINE_CHANNEL_KEY,
)
from app.safety.localhost import safe_client
from app.units.u02_webhook import protected
from app.units.u02_webhook.attack import main
from tests.lab_server import serve

scenarios("../specs/u02_偽造webhook.feature")

FAMILY = {"家屬甲": "U-FAKE-FAMILY-A", "家屬乙": "U-FAKE-FAMILY-B", "不認識的 LINE 使用者": "U-FAKE-STRANGER"}
_event_ids = (f"01FAKEEVENT{n:016d}" for n in itertools.count(1000))


def line_sign(body: bytes, key: str) -> str:
    """LINE 的算法：用頻道密鑰對整則內容算 HMAC-SHA256，再轉成 base64。"""
    return base64.b64encode(hmac.new(key.encode(), body, hashlib.sha256).digest()).decode()


def notification(family: str, text: str | None, event_id: str | None = None, redelivery: bool = False) -> bytes:
    """text 是 None 時是貼圖（不是文字的訊息）。"""
    event = {
        "type": "message", "mode": "active", "timestamp": 1797638400000,
        "webhookEventId": event_id or next(_event_ids), "deliveryContext": {"isRedelivery": redelivery},
        "source": {"type": "user", "userId": FAMILY[family]},
        "message": {"type": "text", "id": "100002", "text": text} if text is not None
        else {"type": "sticker", "id": "100003", "packageId": "1", "stickerId": "1"},
    }
    return json.dumps({"destination": "U-FAKE-OFFICIAL-ACCOUNT", "events": [event]}, ensure_ascii=False).encode()


def intercepted() -> dict:
    return json.loads(FAKE_INTERCEPTED_WEBHOOK)


def dump(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()


@pytest.fixture
def lab():
    app = protected.create_app()
    with serve(app) as url:
        yield {"url": url}


@pytest.fixture
def world():
    return {}


def post(lab, body: bytes, signature: str | bytes | None):
    headers = {} if signature is None else {protected.SIGNATURE_HEADER: signature}
    with safe_client(lab["url"]) as client:
        return client.post("/webhook", content=body, headers=headers)


def bookings(lab) -> list[dict]:
    with safe_client(lab["url"]) as client:
        return client.get("/bookings").json()


# ── 假設 ──

@given("LINE 已經送過攔截到的那則通知，系統建立了預約")
def _line_sent_intercepted(lab):
    response = post(lab, FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_INTERCEPTED_SIGNATURE)
    assert response.status_code == 200, response.text


@given(parsers.re(r"LINE 已經送來(?P<family>家屬.)的「(?P<text>.+)」，簽章正確"))
def _line_sent(world, lab, family, text):
    world["body"] = notification(family, text)
    response = post(lab, world["body"], line_sign(world["body"], FAKE_LINE_CHANNEL_KEY))
    assert response.status_code == 200, response.text


# ── 當 ──

@when(parsers.re(r"攻擊者假冒 LINE，用「(?P<kind>.+)」送出(?P<family>家屬.)的「(?P<text>.+)」"))
def _forge(world, lab, kind, family, text):
    body = notification(family, text)
    signature = {
        "不附簽章": None,
        "自己亂編的簽章": base64.b64encode(b"made-up-signature-0123456789abcdef").decode(),
        "格式不合法的亂碼（中文字、不是 base64）": "這不是簽章！@#$%".encode(),
        "別的 LINE 官方帳號的密鑰簽的": line_sign(body, FAKE_OTHER_LINE_CHANNEL_KEY),
    }[kind]
    world["response"] = post(lab, body, signature)


@when(parsers.re(r"攻擊者把攔截到的合法通知改成「(?P<text>.+)」，沿用原本的簽章送出"))
def _tamper_text(world, lab, text):
    payload = intercepted()
    payload["events"][0]["message"]["text"] = text
    world["response"] = post(lab, dump(payload), FAKE_INTERCEPTED_SIGNATURE)


@when("攻擊者把攔截到的合法通知改成家屬乙送的，沿用原本的簽章送出")
def _tamper_sender(world, lab):
    payload = intercepted()
    payload["events"][0]["source"]["userId"] = FAMILY["家屬乙"]
    world["response"] = post(lab, dump(payload), FAKE_INTERCEPTED_SIGNATURE)


@when("攻擊者把攔截到的合法通知的事件編號改掉，沿用原本的簽章送出")
def _tamper_event_id(world, lab):
    payload = intercepted()
    payload["events"][0]["webhookEventId"] = next(_event_ids)
    world["response"] = post(lab, dump(payload), FAKE_INTERCEPTED_SIGNATURE)


@when("攻擊者把同一則通知原封不動再送一次")
def _replay(world, lab):
    world["response"] = post(lab, FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_INTERCEPTED_SIGNATURE)


@when(parsers.re(r"LINE 送來(?P<family>家屬.|不認識的 LINE 使用者)的「(?P<text>.+)」，簽章正確"))
def _line_sends(world, lab, family, text):
    body = notification(family, text)
    world["response"] = post(lab, body, line_sign(body, FAKE_LINE_CHANNEL_KEY))


def line_post(lab, body: bytes):
    return post(lab, body, line_sign(body, FAKE_LINE_CHANNEL_KEY))


@when("LINE 送來沒有事件的測試通知，簽章正確")
def _line_empty(world, lab):
    world["response"] = line_post(lab, dump({"destination": "U-FAKE-OFFICIAL-ACCOUNT", "events": []}))


@when(parsers.re(r"LINE 送來(?P<family>家屬.)的貼圖，簽章正確"))
def _line_sticker(world, lab, family):
    world["response"] = line_post(lab, notification(family, None))


@when("送來一則用頻道密鑰正確簽章、但內容不是正確格式的通知")
def _signed_garbage(world, lab):
    world["response"] = line_post(lab, b'{"events": [{"type": "message"}]}')


@when("LINE 標示「這是重送」，把同一則通知再送一次")
def _line_redelivers(world, lab):
    payload = json.loads(world["body"])
    payload["events"][0]["deliveryContext"]["isRedelivery"] = True
    body = dump(payload)
    world["response"] = post(lab, body, line_sign(body, FAKE_LINE_CHANNEL_KEY))


@when("執行偽造 webhook 的攻擊腳本，目標是防護版")
def _run_script(world, lab):
    world["lines"] = []
    world["code"] = main(["--target", lab["url"]], out=world["lines"].append)


# ── 那麼 ──

@then(parsers.re(r"回應代碼是「(?P<status>\d+)」，訊息是「(?P<message>.+)」"))
def _status_message(world, status, message):
    response = world["response"]
    assert response.status_code == int(status), response.text
    assert response.json() == {"訊息": message}


@then(parsers.re(r"預約清單有「(?P<count>\d+)」筆預約"))
def _count(lab, count):
    assert len(bookings(lab)) == int(count)


@then(parsers.re(r"預約清單有「(?P<count>\d+)」筆預約，預約人是「(?P<who>.+)」"))
def _count_who(lab, count, who):
    listed = bookings(lab)
    assert len(listed) == int(count)
    assert all(b["預約人"] == who for b in listed)


@then(parsers.re(r"腳本報告「(?P<line>.+)」"))
def _reported(world, line):
    assert world["code"] == 0
    assert line in world["lines"], "\n".join(world["lines"])
