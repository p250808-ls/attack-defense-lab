"""LAB-VULNERABLE：故意有漏洞的練習目標，只在本機（127.0.0.1 或 Docker 內部網路）跑，永遠不部署。

暴力破解與撞庫的漏洞版（情境：照服紀錄系統的登入，接續 u01）：
- 沒有「每個帳號」的失敗上限：攻擊者對同一帳號愛試幾次就試幾次，分散到很多位址也不會被擋。
- 密碼照固定規則「FAKE-PASSWORD-角色-代號」、又寫在程式裡（app/fake_data.py）：
  有規則 → 照規則組一份小字典就猜得到；寫在程式裡 → 看得到原始碼的人直接拿得到。

攻擊者拿一份照規則組出來的字典一個一個試，就能把每個帳號的密碼猜出來。
"""
from fastapi import Body, FastAPI
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_CARE_ACCOUNTS

WRONG_LOGIN = "帳號或密碼錯誤"


def log_in(name: str, password: str) -> tuple[int, dict]:
    """漏洞：沒有任何次數限制；密碼就是照規則、寫在程式裡的那組，猜得到就直接登入。"""
    account = FAKE_CARE_ACCOUNTS.get(name)
    if account is None or password != account["密碼"]:
        return 401, {"訊息": WRONG_LOGIN}
    return 200, {"登入代號": f"VULN-TOKEN-{name}"}  # 漏洞版的代號還猜得到，但這題只示範「硬猜密碼」


app = FastAPI(title="暴力破解：照服紀錄系統登入（漏洞版）")


@app.post("/login")
def login(name: str = Body(alias="帳號"), password: str = Body(alias="密碼")) -> JSONResponse:
    status, payload = log_in(name, password)
    return JSONResponse(status_code=status, content=payload)


@app.post("/unlock")
def unlock(supervisor: str = Body(alias="督導"), target: str = Body(alias="帳號")) -> JSONResponse:
    """漏洞：用請求內容裡自己填的「督導」欄位認身分，完全沒有檢查登入。
    沒登入的攻擊者只要在內容裡自稱督導，就能替任何帳號解鎖、把失敗計數歸零、無限猜。"""
    managed = FAKE_CARE_ACCOUNTS.get(supervisor, {}).get("督導", ())
    if target not in managed:
        return JSONResponse(status_code=403, content={"訊息": "你沒有權限解鎖這個帳號"})
    return JSONResponse(status_code=200, content={"訊息": f"{supervisor} 解鎖 {target}"})
