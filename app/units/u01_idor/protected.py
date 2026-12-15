"""防護版練習目標：照服紀錄系統（越權查看）。

三道防護：
1. 每次都檢查「這筆紀錄是不是你負責的」（督導：是不是你督導的照服員的），列表也一樣。
2. 紀錄編號是猜不到的亂數，不是 1、2、3 的流水號。
3. 「別人的紀錄」和「不存在的紀錄」回一模一樣的話（查無此紀錄），攻擊者分辨不出哪個編號真的有資料。
這個單元假設「登入」本身是安全的：登入代號每次啟動都隨機產生、猜不到（登入憑證的攻防在別的單元示範）。
規則寫在下面的函式裡，網頁介面只負責呼叫它們、把結果送回去。
"""
import hmac
import secrets

from fastapi import Body, FastAPI, Header
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_CARE_RECORDS

LOGIN_FIRST = "請先登入"
WRONG_LOGIN = "帳號或密碼錯誤"
NOT_FOUND = "查無此紀錄"
ONLY_OWNER_EDITS = "只有負責的照服員可以修改這筆紀錄"
NO_DELETE = "照服紀錄不能刪除"
SHOWN = ("編號", "照服員", "個案", "日期", "內容")  # 回應裡給看的欄位（流水號不給）


def new_store() -> dict[str, dict]:
    """{紀錄編號: 紀錄}；每次啟動都從假資料複製一份，練習時改壞了重開就好。"""
    return {record["編號"]: dict(record) for record in FAKE_CARE_RECORDS}


def new_logins() -> dict[str, dict]:
    """{登入代號: 帳號}：每次啟動都重新隨機產生，猜不到。"""
    return {secrets.token_urlsafe(16): account for account in FAKE_CARE_ACCOUNTS.values()}


def log_in(logins: dict[str, dict], name: str, password: str) -> tuple[int, dict]:
    """帳號密碼對了，給這個帳號的登入代號；不對一律回同一句話（不透露是帳號錯還是密碼錯）。"""
    account = FAKE_CARE_ACCOUNTS.get(name)
    if account is None or not hmac.compare_digest(password.encode(), account["密碼"].encode()):
        return 401, {"訊息": WRONG_LOGIN}
    token = next(token for token, who in logins.items() if who is account)
    return 200, {"登入代號": token}


def can_see(account: dict, record: dict) -> bool:
    return record["照服員"] == account["名稱"] or record["照服員"] in account["督導"]


def show(record: dict) -> dict:
    return {field: record[field] for field in SHOWN}


def _find(store: dict, account: dict | None, record_id: str) -> tuple[int, dict, dict | None]:
    """找出「這個人看得到的」這筆紀錄；看不到和不存在一律回查無此紀錄。"""
    if account is None:
        return 401, {"訊息": LOGIN_FIRST}, None
    record = store.get(record_id)
    if record is None or not can_see(account, record):
        return 404, {"訊息": NOT_FOUND}, None
    return 200, show(record), record


def read_record(store: dict, account: dict | None, record_id: str) -> tuple[int, dict]:
    status, body, _ = _find(store, account, record_id)
    return status, body


def list_records(store: dict, account: dict | None, caregiver: str | None = None) -> tuple[int, dict | list]:
    """只列這個人看得到的紀錄；篩選條件只能在「看得到的」裡面再篩，不能擴大範圍。"""
    if account is None:
        return 401, {"訊息": LOGIN_FIRST}
    visible = [r for r in store.values() if can_see(account, r)]
    chosen = [r for r in visible if caregiver is None or r["照服員"] == caregiver]
    return 200, [show(r) for r in sorted(chosen, key=lambda r: r["日期"])]


def update_record(store: dict, account: dict | None, record_id: str, content: str) -> tuple[int, dict]:
    status, body, record = _find(store, account, record_id)
    if record is None:
        return status, body
    if record["照服員"] != account["名稱"]:
        return 403, {"訊息": ONLY_OWNER_EDITS}
    record["內容"] = content
    return 200, show(record)


def delete_record(store: dict, account: dict | None, record_id: str) -> tuple[int, dict]:
    status, body, record = _find(store, account, record_id)
    if record is None:
        return status, body
    return 403, {"訊息": NO_DELETE}


def create_app() -> FastAPI:
    app = FastAPI(title="越權查看：照服紀錄系統（防護版）")  # pragma: no mutate（只是說明文件的標題）
    app.state.store = store = new_store()
    app.state.logins = logins = new_logins()

    def who(token: str | None) -> dict | None:
        return logins.get(token)  # type: ignore[arg-type]  沒帶登入代號（None）也查不到

    def reply(result: tuple[int, dict | list]) -> JSONResponse:
        return JSONResponse(status_code=result[0], content=result[1])

    @app.post("/login")
    def login(name: str = Body(alias="帳號"), password: str = Body(alias="密碼")) -> JSONResponse:
        return reply(log_in(logins, name, password))

    @app.get("/records")
    def records(caregiver: str | None = None, x_lab_user: str | None = Header(default=None)) -> JSONResponse:
        return reply(list_records(store, who(x_lab_user), caregiver))

    @app.get("/records/{record_id}")
    def read(record_id: str, x_lab_user: str | None = Header(default=None)) -> JSONResponse:
        return reply(read_record(store, who(x_lab_user), record_id))

    @app.put("/records/{record_id}")
    def update(record_id: str, content: str = Body(embed=True, alias="內容"),
               x_lab_user: str | None = Header(default=None)) -> JSONResponse:
        return reply(update_record(store, who(x_lab_user), record_id, content))

    @app.delete("/records/{record_id}")
    def delete(record_id: str, x_lab_user: str | None = Header(default=None)) -> JSONResponse:
        return reply(delete_record(store, who(x_lab_user), record_id))

    return app


app = create_app()
