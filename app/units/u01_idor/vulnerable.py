"""LAB-VULNERABLE：漏洞版練習目標。只能在本機（127.0.0.1）或 Docker 內部網路跑，永遠不部署。

越權查看的漏洞（照服紀錄系統）：
- 只檢查「有沒有登入」，沒檢查「這筆紀錄是不是你的」：看、改、刪別人的紀錄都照做
- 紀錄編號是 1、2、3 的流水號，猜得到下一筆
- 列表的篩選條件照單全收：指定照服員 B，就列出 B 的紀錄
"""
import secrets

from fastapi import Body, FastAPI, Header
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_CARE_RECORDS

app = FastAPI(title="越權查看：照服紀錄系統（漏洞版）")
store = {record["流水號"]: dict(record) for record in FAKE_CARE_RECORDS}
# 登入和防護版一樣安全（每次啟動隨機產生）：這個單元的漏洞不在登入，在「沒檢查這筆是不是你的」
logins = {secrets.token_urlsafe(16): account for account in FAKE_CARE_ACCOUNTS.values()}


def _show(record):
    return {"編號": str(record["流水號"]), **{k: record[k] for k in ("照服員", "個案", "日期", "內容")}}


def _login(x_lab_user):
    return logins.get(x_lab_user) if x_lab_user else None


@app.post("/login")
def login(name: str = Body(alias="帳號"), password: str = Body(alias="密碼")):
    account = FAKE_CARE_ACCOUNTS.get(name)
    if account is None or password != account["密碼"]:
        return JSONResponse(status_code=401, content={"訊息": "帳號或密碼錯誤"})
    return {"登入代號": next(token for token, who in logins.items() if who is account)}


@app.get("/records")
def records(caregiver: str | None = None, x_lab_user: str | None = Header(default=None)):
    account = _login(x_lab_user)
    if account is None:
        return JSONResponse(status_code=401, content={"訊息": "請先登入"})
    who = caregiver or account["名稱"]  # 漏洞：篩選條件照單全收
    return [_show(r) for r in store.values() if r["照服員"] == who]


@app.get("/records/{record_id}")
def read(record_id: int, x_lab_user: str | None = Header(default=None)):
    if _login(x_lab_user) is None:
        return JSONResponse(status_code=401, content={"訊息": "請先登入"})
    if record_id not in store:
        return JSONResponse(status_code=404, content={"訊息": "查無此紀錄"})
    return _show(store[record_id])  # 漏洞：沒檢查這筆是不是你的


@app.put("/records/{record_id}")
def update(record_id: int, content: str = Body(embed=True, alias="內容"),
           x_lab_user: str | None = Header(default=None)):
    if _login(x_lab_user) is None:
        return JSONResponse(status_code=401, content={"訊息": "請先登入"})
    if record_id not in store:
        return JSONResponse(status_code=404, content={"訊息": "查無此紀錄"})
    store[record_id]["內容"] = content  # 漏洞：誰都能改
    return _show(store[record_id])


@app.delete("/records/{record_id}")
def delete(record_id: int, x_lab_user: str | None = Header(default=None)):
    if _login(x_lab_user) is None:
        return JSONResponse(status_code=401, content={"訊息": "請先登入"})
    if record_id not in store:
        return JSONResponse(status_code=404, content={"訊息": "查無此紀錄"})
    del store[record_id]  # 漏洞：誰都能刪
    return {"訊息": "已刪除"}
