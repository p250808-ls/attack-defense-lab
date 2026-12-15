"""時間差攻擊──猜簽章的防護版（情境：LINE 官方帳號收預約，接續 u02）。

兩道防護：
1. 固定時間的比對（hmac.compare_digest）：不管錯在第幾個字都花一樣久，攻擊者量不出差別。
2. 同一個連線位址 15 分鐘內送錯簽章太多次，暫時擋下並寄告警：
   - 來源用「連線本身的位址」認（route 用 request.client.host），不看請求裡自己填的欄位（例如標頭）。
   - 送對的不會清掉送錯的次數（否則攻擊者每猜錯幾次就重送一則攔截到的合法通知，就能把計數清掉、無限猜）。
   - 只看最近 15 分鐘內的送錯次數；滿 10 次就擋 15 分鐘，被擋下期間連正確簽章也不收。
   - 當天第一次因為某個位址被擋下時寄一封告警給資訊組，同一個位址一天只寄一封。

時間由 clock() 決定（測試用假時鐘）。這一題只做「收通知」的部分；建立／取消預約、只處理一次，和 u02 一樣。
"""
import base64
import hashlib
import hmac
import json
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_ALERT_RECIPIENT, FAKE_LINE_CHANNEL_KEY, FAKE_LINE_USERS

SIGNATURE_HEADER = "X-Line-Signature"  # pragma: no mutate（HTTP 標頭不分大小寫）
THRESHOLD = 10  # 15 分鐘內送錯這麼多次就擋下
WINDOW = timedelta(minutes=15)  # 只看最近這段時間內的送錯次數
BLOCK = timedelta(minutes=15)  # 擋多久

BAD_SIGNATURE = "簽章不正確"
BLOCKED = "這個來源送錯太多次，暫時拒絕，請稍後再試"
ALREADY_DONE = "這則通知已經處理過，不重複執行"
BAD_FORMAT = "通知格式不正確"
NOT_UNDERSTOOD = "看不懂這則訊息"
NO_EVENTS = "沒有事件"
CANCELLED = "已取消全部預約"
NOT_LINKED = "請先綁定帳號"

def alert_text(source: str) -> str:
    return f"有連線位址 15 分鐘內送錯簽章 {THRESHOLD} 次，可能正在猜簽章，已暫時擋下該位址（{source}）"

BOOKING = re.compile(r"預約 (?P<date>\d{4}-\d{2}-\d{2}) (?P<service>\S+)")


@dataclass
class Guard:
    """每個連線位址的送錯紀錄與擋下狀態；過了午夜，當天寄過的告警重算。"""
    day: date | None = None
    wrongs: dict[str, list[datetime]] = field(default_factory=lambda: defaultdict(list))
    blocked_until: dict[str, datetime] = field(default_factory=dict)
    alerted: set[str] = field(default_factory=set)

    def roll(self, now: datetime) -> None:
        if now.date() != self.day:
            self.day, self.alerted = now.date(), set()


def sign(body: bytes, key: str) -> str:
    return base64.b64encode(hmac.new(key.encode(), body, hashlib.sha256).digest()).decode()


def verify(body: bytes, signature: str | None, key: str) -> bool:
    """簽章對不對。用固定時間的比對；先轉成位元組，中文亂碼的簽章也只會「不對」，不會讓程式出錯。"""
    return signature is not None and hmac.compare_digest(sign(body, key).encode(), signature.encode())


def blocked(state, source: str, now: datetime) -> bool:
    until = state.guard.blocked_until.get(source)
    return until is not None and now < until


def record_wrong(state, source: str, now: datetime) -> bool:
    """記一次送錯；回傳「是否因此被擋下」。只算最近 15 分鐘內的送錯。"""
    guard = state.guard
    recent = [t for t in guard.wrongs[source] if t > now - WINDOW]
    recent.append(now)
    guard.wrongs[source] = recent
    if len(recent) < THRESHOLD:
        return False
    guard.blocked_until[source] = now + BLOCK
    if source not in guard.alerted:
        guard.alerted.add(source)
        state.outbox.append({"收件人": FAKE_ALERT_RECIPIENT, "內容": alert_text(source)})
    return True


def handle_text(bookings: list[dict], user_id: str, text: str) -> str:
    who = FAKE_LINE_USERS.get(user_id)
    if who is None:
        return NOT_LINKED
    if text == "取消全部預約":
        bookings[:] = [b for b in bookings if b["預約人"] != who]
        return CANCELLED
    match = BOOKING.fullmatch(text)
    if match is None:
        return NOT_UNDERSTOOD
    bookings.append({"預約人": who, "日期": match["date"], "服務": match["service"]})
    return f"已預約 {match['date']} {match['service']}"


def text_of(event: dict) -> str:
    return event.get("message", {}).get("text", "")  # pragma: no mutate（預設值隨便改都是「看不懂」）


def receive(state, body: bytes, signature: str | None, source: str, now: datetime) -> tuple[int, dict]:
    state.guard.roll(now)
    if blocked(state, source, now):
        return 429, {"訊息": BLOCKED}
    if not verify(body, signature, FAKE_LINE_CHANNEL_KEY):
        if record_wrong(state, source, now):
            return 429, {"訊息": BLOCKED}
        return 400, {"訊息": BAD_SIGNATURE}
    try:
        events = [(e["webhookEventId"], e["source"]["userId"], text_of(e)) for e in json.loads(body)["events"]]
    except (ValueError, KeyError, TypeError, AttributeError):
        return 400, {"訊息": BAD_FORMAT}
    message = NO_EVENTS
    for event_id, user_id, text in events:
        if event_id in state.seen:
            message = ALREADY_DONE
            continue
        state.seen.add(event_id)
        message = handle_text(state.bookings, user_id, text)
    return 200, {"訊息": message}


def create_app(clock: Callable[[], datetime] = datetime.now) -> FastAPI:
    app = FastAPI(title="時間差猜簽章：LINE 官方帳號預約（防護版）")  # pragma: no mutate（只是說明文件的標題）
    app.state.clock = clock
    app.state.guard = Guard()
    app.state.bookings = []
    app.state.seen = set()
    app.state.outbox = []

    @app.post("/webhook")
    async def webhook(request: Request) -> JSONResponse:
        signature = request.headers.get(SIGNATURE_HEADER)
        source = request.client.host  # 來源用連線位址認，不看請求裡自己填的欄位
        status, payload = receive(app.state, await request.body(), signature, source, app.state.clock())
        return JSONResponse(status_code=status, content=payload)

    @app.get("/bookings")
    def bookings() -> list[dict]:
        return app.state.bookings

    return app


app = create_app()
