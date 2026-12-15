"""LAB-VULNERABLE：漏洞版練習目標。只能在本機（127.0.0.1）或 Docker 內部網路跑，永遠不部署。

偽造 webhook 的漏洞（LINE 官方帳號收預約）：
- 收到通知就照做，不檢查 X-Line-Signature：誰都能假冒 LINE，用家屬的名義建立或取消預約
- 不記得處理過哪些通知：同一則通知重送幾次，就處理幾次
"""
import json

from fastapi import FastAPI, Request

from app.units.u02_webhook.protected import NO_EVENTS, handle_text

app = FastAPI(title="偽造 webhook：LINE 官方帳號預約（漏洞版）")
bookings: list[dict] = []


@app.post("/webhook")
async def webhook(request: Request):
    message = NO_EVENTS
    for event in json.loads(await request.body())["events"]:
        message = handle_text(bookings, event["source"]["userId"], event["message"]["text"])
    return {"訊息": message}


@app.get("/bookings")
def list_bookings():
    return bookings
