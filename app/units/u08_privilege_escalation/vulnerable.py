"""LAB-VULNERABLE：漏洞版練習目標。只能在本機（127.0.0.1）或 Docker 內部網路跑，永遠不部署。

權限提升的漏洞（照服紀錄系統的帳號管理）：
- 停用／啟用帳號只檢查「有沒有登入」，沒檢查「你是不是系統管理員」
- 以為「畫面上把停用按鈕對照服員藏起來」就夠了，後端照單全收
所以任何登入的人（照服員、督導）自己湊一個停用請求送出去，就能停掉任何帳號，包括把系統管理員停掉。
"""
import secrets

from fastapi import Body, FastAPI, Header
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_SYSTEM_ADMIN

app = FastAPI(title="權限提升：帳號管理（漏洞版）")
accounts = {name: {"密碼": a["密碼"], "狀態": "啟用"} for name, a in FAKE_CARE_ACCOUNTS.items()}
accounts[FAKE_SYSTEM_ADMIN["名稱"]] = {"密碼": FAKE_SYSTEM_ADMIN["密碼"], "狀態": "啟用"}
# 登入和防護版一樣安全（每次啟動隨機產生）：這個單元的漏洞不在登入，在「沒檢查你是不是管理員」
logins = {secrets.token_urlsafe(16): account for account in accounts.values()}


def _login(x_lab_user):
    return logins.get(x_lab_user) if x_lab_user else None


@app.post("/login")
def login(name: str = Body(alias="帳號"), password: str = Body(alias="密碼")):
    account = accounts.get(name)
    if account is None or password != account["密碼"]:
        return JSONResponse(status_code=401, content={"訊息": "帳號或密碼錯誤"})
    return {"登入代號": next(token for token, who in logins.items() if who is account)}


@app.post("/accounts/disable")
def disable(name: str = Body(embed=True, alias="帳號"), x_lab_user: str | None = Header(default=None)):
    if _login(x_lab_user) is None:
        return JSONResponse(status_code=401, content={"訊息": "請先登入"})
    if name not in accounts:
        return JSONResponse(status_code=404, content={"訊息": "查無此帳號"})
    accounts[name]["狀態"] = "停用"  # 漏洞：沒檢查你是不是系統管理員
    return {"訊息": "已停用帳號"}


@app.post("/accounts/enable")
def enable(name: str = Body(embed=True, alias="帳號"), x_lab_user: str | None = Header(default=None)):
    if _login(x_lab_user) is None:
        return JSONResponse(status_code=401, content={"訊息": "請先登入"})
    if name not in accounts:
        return JSONResponse(status_code=404, content={"訊息": "查無此帳號"})
    accounts[name]["狀態"] = "啟用"  # 漏洞：沒檢查你是不是系統管理員
    return {"訊息": "已啟用帳號"}
