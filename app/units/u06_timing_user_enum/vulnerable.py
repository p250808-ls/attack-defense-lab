"""LAB-VULNERABLE：故意有漏洞的練習目標，只在本機（127.0.0.1 或 Docker 內部網路）跑，永遠不部署。

時間差試出帳號的漏洞版（情境：照服紀錄系統的登入，接續 u01）：
- 帳號不存在時，不算密碼雜湊就馬上回「帳號或密碼錯誤」；帳號存在時才算雜湊、回得比較慢。
  攻擊者量回應時間（回得快的沒註冊、回得慢的有註冊）就能試出哪些帳號存在，不用知道任何人的密碼。
- 沒有速率限制：攻擊者愛試幾次就試幾次。

這個漏洞的時間差來自「帳號不存在時少算一次密碼雜湊」，本身就是毫秒等級，隔著網路量得出來，不需要另外故意放大。
正式迭代次數 600000，和防護版一樣；帳號存在時也只算一次雜湊（和防護版一樣），差別只在「帳號不存在時完全不算」。
"""
import hashlib
import hmac

from fastapi import Body, FastAPI
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_CARE_ACCOUNTS

WRONG_LOGIN = "帳號或密碼錯誤"
HASH_NAME = "sha256"
ITERATIONS = 600000
SALT = b"lab-fixed-salt-u06"  # 練習用固定鹽；真實系統每個帳號要用不同的隨機鹽


def password_hash(password: str) -> bytes:
    return hashlib.pbkdf2_hmac(HASH_NAME, password.encode(), SALT, ITERATIONS)


# 先算好正確密碼的雜湊（和防護版一樣只算一次）：登入時帳號存在就算一次輸入的密碼來比對
HASHES = {name: password_hash(acc["密碼"]) for name, acc in FAKE_CARE_ACCOUNTS.items()}


def log_in(name: str, password: str) -> tuple[int, dict]:
    """漏洞：帳號不存在就直接回，不算雜湊（回得快）；帳號存在才算一次雜湊比對（回得慢）。"""
    stored = HASHES.get(name)
    if stored is None:
        return 401, {"訊息": WRONG_LOGIN}  # 沒算雜湊，回得快 → 洩漏「這個帳號不存在」
    if not hmac.compare_digest(password_hash(password), stored):
        return 401, {"訊息": WRONG_LOGIN}
    return 200, {"登入代號": f"VULN-TOKEN-{name}"}  # 漏洞版的代號還猜得到，但這題只示範「試出帳號」


app = FastAPI(title="試出帳號：照服紀錄系統登入（漏洞版）")


@app.post("/login")
def login(name: str = Body(alias="帳號"), password: str = Body(alias="密碼")) -> JSONResponse:
    status, payload = log_in(name, password)
    return JSONResponse(status_code=status, content=payload)
