"""防護版練習目標：抽屜上了鎖，每次都檢查鑰匙。

鑰匙用 hmac.compare_digest 比對（不管錯在第幾個字都花一樣久，避免被量時間猜出來）。
規則寫在 open_drawer，網頁介面只負責呼叫它、把結果送回去。
"""
import hmac

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_LAB_KEY, FAKE_SECRET

ASK_FOR_KEY = "請先出示鑰匙"

app = FastAPI(title="範例單元：沒上鎖的抽屜（防護版）")


def open_drawer(key: str | None) -> tuple[int, dict]:
    """（HTTP 狀態碼, 回應內容）：鑰匙對才給看。"""
    if key is None or not hmac.compare_digest(key.encode(), FAKE_LAB_KEY.encode()):
        return 401, {"訊息": ASK_FOR_KEY}
    return 200, {"內容": FAKE_SECRET}


@app.get("/drawer")
def drawer(x_lab_key: str | None = Header(default=None)) -> JSONResponse:
    status, body = open_drawer(x_lab_key)
    return JSONResponse(status_code=status, content=body)
