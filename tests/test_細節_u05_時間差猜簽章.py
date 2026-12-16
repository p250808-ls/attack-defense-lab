"""u05 的細節測試（AI 維護）：補規格沒直接打到的角落，確保涵蓋率與變異測試。只打防護版。"""
import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta
from pathlib import Path

from app.fake_data import FAKE_INTERCEPTED_SIGNATURE, FAKE_INTERCEPTED_WEBHOOK
from app.fake_data import FAKE_LINE_CHANNEL_KEY as KEY
from app.safety.localhost import safe_client
from app.units.u05_timing_guess_code import attack, protected
from tests.lab_server import serve

AT_TEN = datetime(2026, 12, 16, 10, 0)


def sign(body: bytes) -> str:
    return base64.b64encode(hmac.new(KEY.encode(), body, hashlib.sha256).digest()).decode()


def booking_body(user: str, text: str, event_id: str = "01DETAIL0000000000000000001") -> bytes:
    return json.dumps({
        "destination": "U-FAKE-OFFICIAL-ACCOUNT",
        "events": [{"type": "message", "webhookEventId": event_id,
                    "source": {"type": "user", "userId": user},
                    "message": {"type": "text", "text": text}}],
    }, ensure_ascii=False).encode()


def fresh():
    return protected.create_app(clock=lambda: AT_TEN)


# ── 防護版 ──

def test_比對簽章一定用固定時間的_compare_digest(monkeypatch):
    calls = []
    real = protected.hmac.compare_digest
    monkeypatch.setattr(protected.hmac, "compare_digest", lambda a, b: calls.append((a, b)) or real(a, b))
    body = FAKE_INTERCEPTED_WEBHOOK.encode()
    assert protected.verify(body, FAKE_INTERCEPTED_SIGNATURE, KEY) is True
    assert protected.verify(body, "這不是簽章", KEY) is False
    assert protected.verify(body, None, KEY) is False
    assert calls  # 真的呼叫到 compare_digest


def test_沒綁定的使用者():
    bookings = []
    assert protected.handle_text(bookings, "U-FAKE-STRANGER-1", "預約 2026-12-20 居家服務") == protected.NOT_LINKED
    assert bookings == []


def test_取消全部預約():
    bookings = [{"預約人": "家屬甲（假）", "日期": "2026-12-20", "服務": "居家服務"}]
    assert protected.handle_text(bookings, "U-FAKE-FAMILY-A", "取消全部預約") == protected.CANCELLED
    assert bookings == []


def test_看不懂的訊息():
    bookings = []
    assert protected.handle_text(bookings, "U-FAKE-FAMILY-A", "你好") == protected.NOT_UNDERSTOOD
    assert bookings == []


def test_簽章正確但內容不是通知格式():
    app = fresh()
    body = b"not a json webhook"
    code, payload = protected.receive(app.state, body, sign(body), "203.0.113.10", AT_TEN)
    assert (code, payload["訊息"]) == (400, protected.BAD_FORMAT)


def test_過了午夜告警次數重算():
    app = fresh()
    app.state.guard.alerted = {"198.51.100.23"}
    app.state.guard.day = AT_TEN.date()
    protected.receive(app.state, FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_INTERCEPTED_SIGNATURE,
                      "203.0.113.10", AT_TEN + timedelta(days=1))
    assert app.state.guard.alerted == set()  # 換一天，先前寄過的紀錄清掉


def test_簽章正確但沒有事件():
    app = fresh()
    body = b'{"events": []}'
    code, payload = protected.receive(app.state, body, sign(body), "203.0.113.10", AT_TEN)
    assert (code, payload["訊息"]) == (200, protected.NO_EVENTS)


def test_同一則通知裡第一個事件處理過還是會處理後面的():
    app = fresh()
    app.state.seen.add("ev-old")
    body = json.dumps({"events": [
        {"webhookEventId": "ev-old", "source": {"userId": "U-FAKE-FAMILY-A"}, "message": {"text": "你好"}},
        {"webhookEventId": "ev-new", "source": {"userId": "U-FAKE-FAMILY-A"},
         "message": {"text": "預約 2026-12-20 居家服務"}},
    ]}, ensure_ascii=False).encode()
    code, _ = protected.receive(app.state, body, sign(body), "203.0.113.10", AT_TEN)
    assert code == 200
    assert len(app.state.bookings) == 1  # 第二個事件（新的）照樣建立預約


def test_送錯第_10_次擋下後連正確簽章也不收():
    app = fresh()
    for _ in range(10):
        protected.receive(app.state, b"x", "A" * 44, "198.51.100.23", AT_TEN)
    assert app.state.guard.blocked_until["198.51.100.23"] == AT_TEN + protected.BLOCK
    # 擋下期間送正確簽章：直接被擋，不處理
    code, payload = protected.receive(app.state, FAKE_INTERCEPTED_WEBHOOK.encode(),
                                      FAKE_INTERCEPTED_SIGNATURE, "198.51.100.23", AT_TEN)
    assert (code, payload["訊息"]) == (429, protected.BLOCKED)
    assert app.state.bookings == []


def test_剛好滿_15_分鐘的舊錯誤不算():
    app = fresh()
    app.state.guard.wrongs["198.51.100.23"] = [AT_TEN] * 9
    # 到 AT_TEN + 15 分，先前 9 次剛好滿 15 分鐘（> 視窗，不算），這次是視窗內第 1 次，不會擋
    blocked = protected.record_wrong(app.state, "198.51.100.23", AT_TEN + protected.WINDOW)
    assert blocked is False
    assert app.state.guard.wrongs["198.51.100.23"] == [AT_TEN + protected.WINDOW]


def test_同一個位址同一天只寄一封告警():
    app = fresh()
    for _ in range(10):  # 第一次被擋下，寄 1 封
        protected.receive(app.state, b"x", "A" * 44, "198.51.100.23", AT_TEN)
    later = AT_TEN + timedelta(minutes=16)  # 過了擋下的 15 分鐘
    for _ in range(10):  # 同一天、同一位址再被擋一次
        protected.receive(app.state, b"x", "A" * 44, "198.51.100.23", later)
    assert len(app.state.outbox) == 1  # 同一位址一天只寄一封


def test_http_路由用連線位址並能查預約():
    app = fresh()
    with serve(app) as url, safe_client(url) as client:
        body = booking_body("U-FAKE-FAMILY-A", "預約 2026-12-20 居家服務")
        reply = client.post("/webhook", content=body, headers={protected.SIGNATURE_HEADER: sign(body)})
        assert reply.status_code == 200
        bad = client.post("/webhook", content=body, headers={protected.SIGNATURE_HEADER: "A" * 44})
        assert bad.status_code == 400
        assert client.get("/bookings").json() == [{"預約人": "家屬甲（假）", "日期": "2026-12-20", "服務": "居家服務"}]
    # 連線位址是 127.0.0.1（本機測試），送錯那次記在這個位址底下
    assert app.state.guard.wrongs["127.0.0.1"]


# ── 攻擊腳本 ──

def test_開頭有法律提醒():
    assert "妨害電腦使用罪" in Path("app/units/u05_timing_guess_code/attack.py").read_text(encoding="utf-8")


def test_report_兩種比對():
    lines = attack.report(FAKE_INTERCEPTED_SIGNATURE)
    assert lines[0].startswith("💥 會洩漏的比對")
    assert lines[1].startswith("🛡️ 固定時間的比對")


def test_main_打防護版會被速率限制擋下():
    app = fresh()
    out = []
    with serve(app) as url:
        code = attack.main(["--target", url], out=out.append)
    assert code == 0
    assert any("送到第 10 次就被擋下" in line for line in out)


def test_沒有速率限制時送好送滿都不被擋():
    """漏洞版沒有速率限制：rate_limit_probe 會送滿 MAX_SENDS 次都不被擋。用假的回應物件模擬，不連任何網路。"""
    class Reply:
        status_code = 400

        def json(self):
            return {"訊息": "簽章不正確"}

    class Client:
        def __init__(self):
            self.sent = 0

        def post(self, *args, **kwargs):
            self.sent += 1
            return Reply()

    client = Client()
    assert "都沒被擋下" in attack.rate_limit_probe(client)
    assert client.sent == attack.MAX_SENDS


def test_common_prefix_對到第幾個字():
    assert attack.common_prefix("abc", "abc") == 3
    assert attack.common_prefix("abd", "abc") == 2
    assert attack.common_prefix("xyz", "abc") == 0
    assert attack.common_prefix("ab", "abcd") == 2  # 長度不同時取較短的


def test_會洩漏的比對回報對到第幾個字():
    ask = attack.leaky_oracle("abc")
    assert ask("abc") == 3
    assert ask("abd") == 2
    assert ask("zzz") == 0


def test_固定時間的比對只回報對或不對():
    ask = attack.consttime_oracle("abc")
    assert ask("abc") == 3.0
    assert ask("abd") == 0.0
    assert ask("ab") == 0.0


def test_crack_會洩漏的比對猜得出_固定時間的猜不出():
    target_sig = "aB3+/"  # 5 個字，都在 CHARSET 裡
    guess, queries = attack.crack(attack.leaky_oracle(target_sig), len(target_sig))
    assert guess == target_sig
    assert queries == len(target_sig) * len(attack.CHARSET)
    none, q2 = attack.crack(attack.consttime_oracle(target_sig), len(target_sig))
    assert none is None
    assert q2 == len(attack.CHARSET)  # 第一個字就卡住，只掃過一輪


def test_main_沒給目標會被_argparse_擋下():
    import pytest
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
