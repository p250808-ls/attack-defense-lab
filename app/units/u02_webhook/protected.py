"""偽造 webhook 的防護版（情境：LINE 官方帳號收預約）。

家屬在 LINE 官方帳號傳「預約 2026-12-20 居家服務」，LINE 把訊息轉送（webhook）到這裡，系統建立預約。

防護：
1. 驗簽章：每次都用頻道密鑰對「收到的整則內容」重算簽章，和 X-Line-Signature 比對，對不上就拒絕（400）。
   內容改一個字、換個名義、換個事件編號，原本的簽章就對不上；攻擊者沒有密鑰，算不出新的簽章。
2. 比對前先轉成位元組：簽章欄位是攻擊者填的，可能是中文亂碼。直接拿字串比對，遇到中文會讓程式出錯（500）。
   比對用 hmac.compare_digest：不管錯在第幾個字都花一樣久，攻擊者沒辦法量時間一個字一個字猜。
3. 只處理一次：記下處理過的事件編號（webhookEventId），同一則通知再來就回 200「已經處理過」但不再執行。
   回 200 是因為 LINE 收到錯誤會一直重送；LINE 自己重送時事件編號不變，所以真的重送也只處理一次。
   練習版記在記憶體，重開就忘；正式系統要存進資料庫並保留一段時間，否則重開後舊通知又能重送。
4. 不另外拒收「太舊的通知」：LINE 在網路不穩時可能隔一段時間才重送真的通知，時間設太短會擋到正常通知；
   重送靠第 3 點擋（這也是 LINE 官方建議的做法）。
"""
import base64
import hashlib
import hmac
import json
import re

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_LINE_CHANNEL_KEY, FAKE_LINE_USERS

SIGNATURE_HEADER = "X-Line-Signature"  # pragma: no mutate（HTTP 標頭不分大小寫）
BAD_SIGNATURE = "簽章不正確"
ALREADY_DONE = "這則通知已經處理過，不重複執行"
BAD_FORMAT = "通知格式不正確"
NOT_UNDERSTOOD = "看不懂這則訊息"
NO_EVENTS = "沒有事件"
CANCELLED = "已取消全部預約"
NOT_LINKED = "請先綁定帳號"
BOOKING = re.compile(r"預約 (?P<date>\d{4}-\d{2}-\d{2}) (?P<service>\S+)")


def handle_text(bookings: list[dict], user_id: str, text: str) -> str:
    """照家屬傳的文字建立或取消預約，回給家屬看的訊息。"""
    who = FAKE_LINE_USERS.get(user_id)
    if who is None:  # 不認識的 LINE 使用者：要先綁定帳號，不替陌生人建立或取消預約
        return NOT_LINKED
    if text == "取消全部預約":
        bookings[:] = [b for b in bookings if b["預約人"] != who]
        return CANCELLED
    match = BOOKING.fullmatch(text)
    if match is None:
        return NOT_UNDERSTOOD
    bookings.append({"預約人": who, "日期": match["date"], "服務": match["service"]})
    return f"已預約 {match['date']} {match['service']}"


def sign(body: bytes, key: str) -> str:
    return base64.b64encode(hmac.new(key.encode(), body, hashlib.sha256).digest()).decode()


def verify(body: bytes, signature: str | None, key: str) -> bool:
    """簽章對不對。先轉成位元組再比：中文亂碼的簽章也只會「不對」，不會讓程式出錯。"""
    return signature is not None and hmac.compare_digest(sign(body, key).encode(), signature.encode())


def text_of(event: dict) -> str:
    """事件裡家屬傳的文字；不是文字的事件（例如加好友、貼圖）當成空白，之後會回「看不懂」。"""
    return event.get("message", {}).get("text", "")  # pragma: no mutate（預設值隨便改都是「看不懂」）


def receive(state: dict, body: bytes, signature: str | None) -> tuple[int, dict]:
    if not verify(body, signature, FAKE_LINE_CHANNEL_KEY):
        return 400, {"訊息": BAD_SIGNATURE}
    try:
        events = [(e["webhookEventId"], e["source"]["userId"], text_of(e)) for e in json.loads(body)["events"]]
    except (ValueError, KeyError, TypeError, AttributeError):
        return 400, {"訊息": BAD_FORMAT}
    message = NO_EVENTS  # LINE 設定 webhook 網址時，會送一則沒有事件的通知來測試
    for event_id, user_id, text in events:
        if event_id in state["seen"]:
            message = ALREADY_DONE
            continue
        state["seen"].add(event_id)
        message = handle_text(state["bookings"], user_id, text)
    return 200, {"訊息": message}


def create_app() -> FastAPI:
    app = FastAPI(title="偽造 webhook：LINE 官方帳號預約（防護版）")  # pragma: no mutate（只是說明文件的標題）
    app.state.lab = state = {"bookings": [], "seen": set()}

    @app.post("/webhook")
    async def webhook(request: Request, signature: str | None = Header(None, alias=SIGNATURE_HEADER)) -> JSONResponse:
        status, body = receive(state, await request.body(), signature)
        return JSONResponse(status_code=status, content=body)

    @app.get("/bookings")
    def bookings() -> list[dict]:
        return state["bookings"]

    return app


app = create_app()
