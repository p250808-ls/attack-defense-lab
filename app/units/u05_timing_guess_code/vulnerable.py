"""LAB-VULNERABLE：故意有漏洞的練習目標，只在本機（127.0.0.1 或 Docker 內部網路）跑，永遠不部署。

時間差猜簽章的漏洞版（情境：LINE 官方帳號收預約）：
- 簽章比對「一個字一個字比、錯了馬上停」：前面對越多字，花越久。攻擊者量回應時間就能一個字一個字猜。
- 沒有速率限制：攻擊者愛送幾次就送幾次。

⚠️ 為了在練習裡幾分鐘內看得出來，這裡每比對對一個字就故意多等 1 毫秒，把差距放大；
   真實世界只差幾奈秒，要量非常多次取中位數。這個「故意放大」只寫在漏洞版，真實系統不會這樣。
"""
import base64
import hashlib
import hmac
import json
import re
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_LINE_CHANNEL_KEY, FAKE_LINE_USERS

SIGNATURE_HEADER = "X-Line-Signature"
AMPLIFY_SECONDS = 0.001  # 每對一個字故意多等的時間（示範用，放大時間差）
BOOKING = re.compile(r"預約 (?P<date>\d{4}-\d{2}-\d{2}) (?P<service>\S+)")


def sign(body: bytes, key: str) -> str:
    return base64.b64encode(hmac.new(key.encode(), body, hashlib.sha256).digest()).decode()


def leaky_equal(expected: str, signature: str) -> bool:
    """一個字一個字比，錯了馬上停；每對一個字多等 1 毫秒（示範用）。對越多字，回越慢。"""
    if len(expected) != len(signature):
        return False
    for a, b in zip(expected, signature, strict=True):
        if a != b:
            return False
        time.sleep(AMPLIFY_SECONDS)
    return True


def verify(body: bytes, signature: str | None, key: str) -> bool:
    return signature is not None and leaky_equal(sign(body, key), signature)


def handle_text(bookings, user_id, text):
    who = FAKE_LINE_USERS.get(user_id)
    if who is None:
        return "請先綁定帳號"
    if text == "取消全部預約":
        bookings[:] = [b for b in bookings if b["預約人"] != who]
        return "已取消全部預約"
    match = BOOKING.fullmatch(text)
    if match is None:
        return "看不懂這則訊息"
    bookings.append({"預約人": who, "日期": match["date"], "服務": match["service"]})
    return f"已預約 {match['date']} {match['service']}"


app = FastAPI(title="時間差猜簽章：LINE 官方帳號預約（漏洞版）")
app.state.bookings = []


@app.post("/webhook")
async def webhook(request: Request) -> JSONResponse:
    body = await request.body()
    signature = request.headers.get(SIGNATURE_HEADER)
    if not verify(body, signature, FAKE_LINE_CHANNEL_KEY):
        return JSONResponse(status_code=400, content={"訊息": "簽章不正確"})
    try:
        events = json.loads(body)["events"]
    except (ValueError, KeyError, TypeError):
        return JSONResponse(status_code=400, content={"訊息": "通知格式不正確"})
    message = "沒有事件"
    for event in events:
        message = handle_text(app.state.bookings, event["source"]["userId"], event.get("message", {}).get("text", ""))
    return JSONResponse(status_code=200, content={"訊息": message})


@app.get("/bookings")
def bookings() -> list[dict]:
    return app.state.bookings
