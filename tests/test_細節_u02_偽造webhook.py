"""偽造 webhook 的細節（由 AI 維護）：防護版規則的其他分支，以及攻擊腳本「攻擊成功」時怎麼報告。

CI 不打漏洞版，所以「攻擊成功」的分支用假的連線物件測（不是真的漏洞版，也不連網路）。
"""
import ast
import json
from pathlib import Path

import pytest

from app.fake_data import (
    FAKE_INTERCEPTED_SIGNATURE,
    FAKE_INTERCEPTED_WEBHOOK,
    FAKE_LINE_CHANNEL_KEY,
    FAKE_OTHER_LINE_CHANNEL_KEY,
)
from app.units.u02_webhook import attack, protected

KEY = FAKE_LINE_CHANNEL_KEY


def fresh() -> dict:
    return {"bookings": [], "seen": set()}


def signed(payload: dict) -> tuple[bytes, str]:
    body = json.dumps(payload, ensure_ascii=False).encode()
    return body, protected.sign(body, KEY)


def event(event_id: str, user_id: str, text: str | None) -> dict:
    found = {"webhookEventId": event_id, "source": {"userId": user_id}}
    if text is not None:
        found["message"] = {"type": "text", "text": text}
    return found


# ── 防護版的規則 ──

def test_攔截到的通知真的是用頻道密鑰簽的():
    assert protected.sign(FAKE_INTERCEPTED_WEBHOOK.encode(), KEY) == FAKE_INTERCEPTED_SIGNATURE
    assert protected.sign(FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_OTHER_LINE_CHANNEL_KEY) != FAKE_INTERCEPTED_SIGNATURE


def test_簽章比對_中文亂碼和空白都只是不對_不會出錯():
    body = FAKE_INTERCEPTED_WEBHOOK.encode()
    assert protected.verify(body, FAKE_INTERCEPTED_SIGNATURE, KEY) is True
    for bad in (None, "", "這不是簽章", FAKE_INTERCEPTED_SIGNATURE[:-1], FAKE_INTERCEPTED_SIGNATURE + "x"):
        assert protected.verify(body, bad, KEY) is False


def test_簽章對但格式不對的通知回格式不正確():
    for raw in (b"not json", b"[]", b'{"events": [{"source": {}}]}', b'{"events": [1]}', b"\xff"):
        assert protected.receive(fresh(), raw, protected.sign(raw, KEY)) == (400, {"訊息": "通知格式不正確"})


def test_沒有事件的通知_LINE_設定網址時會送來測試():
    body, signature = signed({"events": []})
    assert protected.receive(fresh(), body, signature) == (200, {"訊息": "沒有事件"})


def test_不是文字的通知_例如加好友_看不懂但不會出錯():
    state = fresh()
    body, signature = signed({"events": [event("E1", "U-FAKE-FAMILY-A", None)]})
    assert protected.receive(state, body, signature) == (200, {"訊息": "看不懂這則訊息"})
    assert state["bookings"] == [] and state["seen"] == {"E1"}


def test_一則通知裡有好幾個事件_每個各處理一次():
    state = fresh()
    body, signature = signed({"events": [event("E1", "U-FAKE-FAMILY-A", "預約 2026-12-20 居家服務"),
                                         event("E1", "U-FAKE-FAMILY-A", "預約 2026-12-20 居家服務"),
                                         event("E2", "U-FAKE-FAMILY-B", "預約 2026-12-21 陪同就醫")]})
    assert protected.receive(state, body, signature) == (200, {"訊息": "已預約 2026-12-21 陪同就醫"})
    assert state["bookings"] == [{"預約人": "家屬甲（假）", "日期": "2026-12-20", "服務": "居家服務"},
                                 {"預約人": "家屬乙（假）", "日期": "2026-12-21", "服務": "陪同就醫"}]


def test_取消只取消自己的預約():
    bookings = [{"預約人": "家屬甲（假）"}, {"預約人": "家屬乙（假）"}]
    assert protected.handle_text(bookings, "U-FAKE-FAMILY-A", "取消全部預約") == "已取消全部預約"
    assert bookings == [{"預約人": "家屬乙（假）"}]


def test_不認識的_LINE_使用者要先綁定帳號():
    bookings = [{"預約人": "家屬甲（假）"}]
    for text in ("預約 2026-12-20 居家服務", "取消全部預約", "你好"):
        assert protected.handle_text(bookings, "U-SOMEONE", text) == "請先綁定帳號"
    assert bookings == [{"預約人": "家屬甲（假）"}]


def test_看不懂的訊息():
    bookings = []
    for text in ("你好", "預約 明天 居家服務", "預約 2026-12-20", "我要預約 2026-12-20 居家服務", ""):
        assert protected.handle_text(bookings, "U-FAKE-FAMILY-A", text) == "看不懂這則訊息"
    assert bookings == []


def test_比對簽章一定用固定時間的_compare_digest(monkeypatch):
    calls = []
    real = protected.hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)
    monkeypatch.setattr(protected.hmac, "compare_digest", spy)
    body = FAKE_INTERCEPTED_WEBHOOK.encode()
    assert protected.verify(body, FAKE_INTERCEPTED_SIGNATURE, KEY) is True
    assert protected.verify(body, "這不是簽章", KEY) is False
    assert calls == [(FAKE_INTERCEPTED_SIGNATURE.encode(), FAKE_INTERCEPTED_SIGNATURE.encode()),
                     (FAKE_INTERCEPTED_SIGNATURE.encode(), "這不是簽章".encode())]


def test_攻擊腳本沒有用到頻道密鑰():
    """原始碼裡完全不能出現我們的頻道密鑰名稱；fake_data 只能用 from app.fake_data import 指定名稱，
    不能整個載入（import app.fake_data、from app import fake_data 都會被擋），以免繞過名稱檢查。"""
    assert_no_channel_key(Path("app/units/u02_webhook/attack.py").read_text(encoding="utf-8"))


def assert_no_channel_key(source: str):
    assert "FAKE_LINE_CHANNEL_KEY" not in source
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            assert all(not alias.name.startswith("app.fake_data") for alias in node.names), "不能整個載入 fake_data"
        if isinstance(node, ast.ImportFrom):
            whole = node.module == "app" and any(a.name == "fake_data" for a in node.names)
            assert not whole, "不能整個載入 fake_data"
            assert not (node.module == "app.fake_data" and any(a.name == "*" for a in node.names)), "不能 import *"


@pytest.mark.parametrize("source", [
    "from app.fake_data import FAKE_LINE_CHANNEL_KEY",
    "x = 'FAKE_LINE_CHANNEL_KEY'",
    "import app.fake_data",
    "import app.fake_data as data",
    "from app import fake_data",
    "from app import legal, fake_data",
    "from app.fake_data import *",
])
def test_繞過的寫法都會被抓到(source):
    with pytest.raises(AssertionError):
        assert_no_channel_key(source)


def test_指定名稱的寫法可以():
    assert_no_channel_key("from app.fake_data import FAKE_INTERCEPTED_WEBHOOK\nimport app.legal\nfrom app import legal")


# ── 攻擊腳本：用假的連線物件模擬「沒有防護」的回應 ──

class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


class NoProtection:
    """不驗簽章、不記事件編號：收到什麼就照做（和漏洞版一樣的行為，但不是真的漏洞版，也不連網路）。"""

    def __init__(self):
        self.bookings, self.sent = [], []

    def post(self, path, content, headers):
        self.sent.append((path, content, headers))
        found = json.loads(content)["events"][0]
        message = protected.handle_text(self.bookings, found["source"]["userId"], found["message"]["text"])
        return FakeResponse(200, {"訊息": message})


def test_沒有防護時八招都成功():
    client = NoProtection()
    outcomes = [move(client) for move in attack.MOVES]
    assert [attack.describe(o) for o in outcomes] == [
        "💥 不附簽章，假冒 LINE 送預約：攻擊成功，系統照做了（已預約 2026-12-24 居家服務）",
        "💥 自己亂編簽章：攻擊成功，系統照做了（已預約 2026-12-25 居家服務）",
        "💥 用格式不合法的亂碼當簽章：攻擊成功，系統照做了（已預約 2026-12-26 居家服務）",
        "💥 用別的 LINE 官方帳號的密鑰簽：攻擊成功，系統照做了（已預約 2026-12-27 居家服務）",
        "💥 改掉攔截到的通知內容，沿用原簽章：攻擊成功，系統照做了（已取消全部預約）",
        "💥 改成家屬乙的名義，沿用原簽章：攻擊成功，系統照做了（已預約 2026-12-20 居家服務）",
        "💥 改掉攔截到的通知的事件編號，沿用原簽章：攻擊成功，系統照做了（已預約 2026-12-20 居家服務）",
        "💥 攔截到的通知原封不動重送：攻擊成功，系統照做了（已預約 2026-12-20 居家服務）",
    ]
    # 取消之後：家屬乙 1 筆＋改事件編號 1 筆＋重送 2 筆
    assert [b["預約人"] for b in client.bookings] == ["家屬乙（假）"] + ["家屬甲（假）"] * 3


def test_攻擊腳本送出的內容():
    client = NoProtection()
    for move in attack.MOVES:
        move(client)
    reused = {"X-Line-Signature": FAKE_INTERCEPTED_SIGNATURE}
    assert [headers for _, _, headers in client.sent][:4] == [
        {}, {"X-Line-Signature": attack.MADE_UP_SIGNATURE}, {"X-Line-Signature": "這不是簽章！@#$%".encode()},
        {"X-Line-Signature": protected.sign(client.sent[3][1], FAKE_OTHER_LINE_CHANNEL_KEY)}]
    assert [headers for _, _, headers in client.sent][4:] == [reused] * 5
    assert {path for path, _, _ in client.sent} == {"/webhook"}
    original = FAKE_INTERCEPTED_WEBHOOK.encode()
    assert [content for _, content, _ in client.sent][-2:] == [original, original]  # 重送：一個字都沒改

    def expected(event_id=None, text=None, user_id=None):
        payload = json.loads(FAKE_INTERCEPTED_WEBHOOK)
        payload["events"][0].update({k: v for k, v in (("webhookEventId", event_id),) if v})
        if text:
            payload["events"][0]["message"]["text"] = text
        if user_id:
            payload["events"][0]["source"]["userId"] = user_id
        return payload
    sent = [json.loads(content) for _, content, _ in client.sent[:7]]
    ids = attack.FORGED_EVENT_IDS
    assert sent == [
        expected(ids[0], "預約 2026-12-24 居家服務"), expected(ids[1], "預約 2026-12-25 居家服務"),
        expected(ids[3], "預約 2026-12-26 居家服務"), expected(ids[4], "預約 2026-12-27 居家服務"),
        expected(text="取消全部預約"), expected(user_id="U-FAKE-FAMILY-B"), expected(ids[2])]


def test_自己編的事件編號都和攔截到的不一樣():
    ids = {*attack.FORGED_EVENT_IDS, json.loads(FAKE_INTERCEPTED_WEBHOOK)["events"][0]["webhookEventId"]}
    assert len(ids) == 6


def test_沒改任何地方時_和攔截到的通知一個位元組都不差():
    assert attack.intercepted_with(lambda event: None) == FAKE_INTERCEPTED_WEBHOOK.encode()


def test_重送_送兩次_看第二次的結果():
    replies = iter([FakeResponse(200, {"訊息": "已預約 2026-12-20 居家服務"}),
                    FakeResponse(200, {"訊息": "這則通知已經處理過，不重複執行"})])
    client = type("C", (), {"post": lambda self, path, content, headers: next(replies)})()
    assert attack.replay(client) == attack.Outcome(
        "攔截到的通知原封不動重送", False, "被擋下（這則通知已經處理過，不重複執行）")


def test_回應不是物件時用回應代碼當訊息():
    assert attack.judge("招式", FakeResponse(422, ["x"]), "已預約") == attack.Outcome("招式", False, "被擋下（422）")
    assert attack.judge("招式", FakeResponse(500, {}), "已預約") == attack.Outcome("招式", False, "被擋下（500）")
    assert attack.judge("招式", FakeResponse(400, {"訊息": "已預約 但其實是 400"}), "已預約").succeeded is False


def test_只能打本機():
    lines = []
    assert attack.main(["--target", "http://example.com"], out=lines.append) == 2
    assert lines[1] == "拒絕執行：只能攻擊本機的練習目標（127.0.0.1、localhost），其他位址拒絕執行：http://example.com"
    assert "妨害電腦使用罪" in lines[0]


def test_連不上練習目標():
    lines = []
    assert attack.main(["--target", "http://127.0.0.1:9"], out=lines.append) == 3
    assert lines[-1] == "連不上練習目標 http://127.0.0.1:9：請先啟動本機練習環境（docker compose up -d）"


def test_一定要指定目標():
    with pytest.raises(SystemExit):
        attack.main([], out=lambda line: None)
