"""防護版練習目標：照服紀錄系統的帳號管理（權限提升）。

一道防護：每個高權限操作（停用／啟用帳號）都在伺服器端查「你是不是系統管理員」，
而且「你是誰」一律從登入憑證查，不看請求裡自己填的角色；不是管理員就拒絕。
對非管理員，「沒權限」和「帳號不存在」回一模一樣（都先回沒權限），攻擊者分辨不出哪個帳號真的存在。
這個單元假設「登入」本身是安全的：登入代號每次啟動都隨機產生、猜不到（登入憑證的攻防在別的單元示範）。
規則寫在下面的函式裡，網頁介面只負責呼叫它們、把結果送回去。
"""
import hmac
import secrets

from fastapi import Body, FastAPI, Header
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_SYSTEM_ADMIN

LOGIN_FIRST = "請先登入"
WRONG_LOGIN = "帳號或密碼錯誤"
NOT_FOUND = "查無此帳號"
ONLY_ADMIN_DISABLE = "只有系統管理員可以停用帳號"
ONLY_ADMIN_ENABLE = "只有系統管理員可以啟用帳號"
DISABLED_OK = "已停用帳號"
ENABLED_OK = "已啟用帳號"
ADMIN_ROLE = "管理員"
ACTIVE = "啟用"
INACTIVE = "停用"


def _role(account: dict) -> str:
    """從「督導」欄位推角色：有督導別人的是督導，否則是照服員。"""
    return "督導" if account["督導"] else "照服員"


def new_accounts() -> dict[str, dict]:
    """{帳號名稱: 帳號資料}；每次啟動都重建，練習時改壞了重開就好。狀態一開始都是啟用。"""
    accounts = {
        name: {"密碼": a["密碼"], "角色": _role(a), "狀態": ACTIVE}
        for name, a in FAKE_CARE_ACCOUNTS.items()
    }
    accounts[FAKE_SYSTEM_ADMIN["名稱"]] = {"密碼": FAKE_SYSTEM_ADMIN["密碼"], "角色": ADMIN_ROLE, "狀態": ACTIVE}
    return accounts


def new_logins(accounts: dict[str, dict]) -> dict[str, dict]:
    """{登入代號: 帳號}：每次啟動都重新隨機產生，猜不到。"""
    return {secrets.token_urlsafe(16): account for account in accounts.values()}


def log_in(accounts: dict, logins: dict, name: str, password: str) -> tuple[int, dict]:
    """帳號密碼對了，給這個帳號的登入代號；不對一律回同一句話（不透露是帳號錯還是密碼錯）。"""
    account = accounts.get(name)
    if account is None or not hmac.compare_digest(password.encode(), account["密碼"].encode()):
        return 401, {"訊息": WRONG_LOGIN}
    token = next(token for token, who in logins.items() if who is account)
    return 200, {"登入代號": token}


def _set_status(accounts: dict, actor: dict | None, target: str,
                new_status: str, ok_message: str, deny_message: str) -> tuple[int, dict]:
    """停用／啟用共用：先認登入、再認角色（從登入憑證查到的 actor），最後才看帳號在不在。
    非管理員一律先擋（不管目標帳號存不存在），所以不會透露哪個帳號真的存在。"""
    if actor is None:
        return 401, {"訊息": LOGIN_FIRST}
    if actor["角色"] != ADMIN_ROLE:
        return 403, {"訊息": deny_message}
    account = accounts.get(target)
    if account is None:
        return 404, {"訊息": NOT_FOUND}
    account["狀態"] = new_status
    return 200, {"訊息": ok_message}


def disable_account(accounts: dict, actor: dict | None, target: str) -> tuple[int, dict]:
    return _set_status(accounts, actor, target, INACTIVE, DISABLED_OK, ONLY_ADMIN_DISABLE)


def enable_account(accounts: dict, actor: dict | None, target: str) -> tuple[int, dict]:
    return _set_status(accounts, actor, target, ACTIVE, ENABLED_OK, ONLY_ADMIN_ENABLE)


def create_app() -> FastAPI:
    app = FastAPI(title="權限提升：帳號管理（防護版）")  # pragma: no mutate（只是說明文件的標題）
    app.state.accounts = accounts = new_accounts()
    app.state.logins = logins = new_logins(accounts)

    def who(token: str | None) -> dict | None:
        return logins.get(token)  # type: ignore[arg-type]  沒帶登入代號（None）也查不到

    def reply(result: tuple[int, dict]) -> JSONResponse:
        return JSONResponse(status_code=result[0], content=result[1])

    @app.post("/login")
    def login(name: str = Body(alias="帳號"), password: str = Body(alias="密碼")) -> JSONResponse:
        return reply(log_in(accounts, logins, name, password))

    @app.post("/accounts/disable")
    def disable(name: str = Body(embed=True, alias="帳號"),
                x_lab_user: str | None = Header(default=None)) -> JSONResponse:
        return reply(disable_account(accounts, who(x_lab_user), name))

    @app.post("/accounts/enable")
    def enable(name: str = Body(embed=True, alias="帳號"),
               x_lab_user: str | None = Header(default=None)) -> JSONResponse:
        return reply(enable_account(accounts, who(x_lab_user), name))

    return app


app = create_app()
