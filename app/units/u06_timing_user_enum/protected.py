"""時間差試出帳號的防護版（情境：照服紀錄系統的登入，接續 u01）。

兩道防護：
1. 不管帳號存不存在，都用一模一樣的設定算一次密碼雜湊（pbkdf2_hmac / sha256）：兩種情況花一樣久，
   攻擊者量不出差別；而且「帳號不存在」和「密碼錯誤」回一模一樣的整個回應，連看回應都分不出來。
2. 同一個連線位址 15 分鐘內登入失敗太多次，暫時擋下並寄告警（擋住在時間差之外繼續硬試密碼）：
   - 來源用「連線本身的位址」認（route 用 request.client.host），不看請求裡自己填的欄位（例如標頭）。
   - 成功登入不會清掉失敗的次數（否則攻擊者用自己的帳號每失敗幾次就登入一次，就能把計數清掉、無限試）。
   - 只看最近 15 分鐘內的失敗次數；滿 10 次就擋 15 分鐘，被擋下期間連正確帳密也不收。
   - 當天第一次因為某個位址被擋下時寄一封告警給資訊組，同一個位址一天只寄一封。

正式迭代次數 600000（OWASP 對 pbkdf2-sha256 的建議值），沒有特別傳入時就是這個值；
測試為了跑得快，在建立防護版時用參數 iterations 明確傳入較小的值（不是環境變數）。Docker 和 local_only 一律用正式值。
時間由 clock() 決定（測試用假時鐘）。
"""
import hashlib
import hmac
import secrets
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from app.fake_data import FAKE_ALERT_RECIPIENT, FAKE_CARE_ACCOUNTS

WRONG_LOGIN = "帳號或密碼錯誤"
BLOCKED = "這個來源失敗太多次，暫時拒絕，請稍後再試"
HASH_NAME = "sha256"  # pragma: no mutate（演算法名稱改掉會讓雜湊算不出來、整批測試爆掉）
ITERATIONS = 600000  # 沒有特別傳入時的正式迭代次數（OWASP 建議值）
DUMMY_SALT = b"lab-dummy-salt-for-missing-accounts"  # 帳號不存在時也拿它算一次雜湊，花一樣久
THRESHOLD = 10  # 15 分鐘內登入失敗這麼多次就擋下
WINDOW = timedelta(minutes=15)  # 只看最近這段時間內的失敗次數
BLOCK = timedelta(minutes=15)  # 擋多久


def alert_text(source: str) -> str:
    return (f"有連線位址 15 分鐘內登入失敗 {THRESHOLD} 次，可能正在試帳號或猜密碼，"
            f"已暫時擋下該位址（{source}）")


def password_hash(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(HASH_NAME, password.encode(), salt, iterations)


@dataclass
class Guard:
    """每個連線位址的失敗紀錄與擋下狀態；過了午夜，當天寄過的告警重算。"""
    day: date | None = None
    wrongs: dict[str, list[datetime]] = field(default_factory=lambda: defaultdict(list))
    blocked_until: dict[str, datetime] = field(default_factory=dict)
    alerted: set[str] = field(default_factory=set)

    def roll(self, now: datetime) -> None:
        if now.date() != self.day:
            self.day, self.alerted = now.date(), set()


def blocked(state, source: str, now: datetime) -> bool:
    until = state.guard.blocked_until.get(source)
    return until is not None and now < until


def record_wrong(state, source: str, now: datetime) -> bool:
    """記一次登入失敗；回傳「是否因此被擋下」。只算最近 15 分鐘內的失敗（帳號不存在的失敗一樣算）。"""
    guard = state.guard
    recent = [t for t in guard.wrongs[source] if t > now - WINDOW]
    recent.append(now)
    guard.wrongs[source] = recent
    if len(recent) < THRESHOLD:
        return False
    guard.blocked_until[source] = now + BLOCK
    if source not in guard.alerted:
        guard.alerted.add(source)
        state.outbox.append({"收件人": FAKE_ALERT_RECIPIENT, "內容": alert_text(source)})
    return True


def password_ok(state, name: str, password: str) -> bool:
    """帳號密碼對不對。不管帳號存不存在都用一樣的設定「剛好算一次」密碼雜湊，花一樣久。"""
    stored = state.hashes.get(name)
    if stored is None:
        # 帳號不存在：照樣拿一個假鹽算一次一樣設定的雜湊（花一樣久），結果丟掉、回「不對」
        password_hash(password, DUMMY_SALT, state.iterations)
        return False
    given = password_hash(password, state.salts[name], state.iterations)
    return hmac.compare_digest(given, stored)


def attempt_login(state, name: str, password: str, source: str, now: datetime) -> tuple[int, dict]:
    state.guard.roll(now)
    if blocked(state, source, now):
        return 429, {"訊息": BLOCKED}
    if not password_ok(state, name, password):
        if record_wrong(state, source, now):
            return 429, {"訊息": BLOCKED}
        return 401, {"訊息": WRONG_LOGIN}  # 帳號不存在、密碼錯誤都回這一句，分不出
    return 200, {"登入代號": state.tokens[name]}  # 成功不清掉失敗次數


def whoami(state, token: str | None) -> str | None:
    return state.accounts.get(token)  # type: ignore[arg-type]  沒帶登入代號（None）也查不到


def create_app(clock: Callable[[], datetime] = datetime.now, iterations: int = ITERATIONS) -> FastAPI:
    app = FastAPI(title="試出帳號：照服紀錄系統登入（防護版）")  # pragma: no mutate（只是說明文件的標題）
    app.state.clock = clock
    app.state.iterations = iterations
    app.state.guard = Guard()
    app.state.outbox = []
    # 每個帳號一個 16 位元組的隨機鹽、先算好正確密碼的雜湊（登入時只要再算一次「輸入的密碼」就好，剛好算一次）
    app.state.salts = {name: secrets.token_bytes(16) for name in FAKE_CARE_ACCOUNTS}
    app.state.hashes = {name: password_hash(acc["密碼"], app.state.salts[name], iterations)
                        for name, acc in FAKE_CARE_ACCOUNTS.items()}
    # 每個帳號一個隨機登入代號（16 位元組、22 字，猜不到；不會過期，被偷的攻防留到「登入狀態被偷」那題）
    app.state.tokens = {name: secrets.token_urlsafe(16) for name in FAKE_CARE_ACCOUNTS}
    app.state.accounts = {token: name for name, token in app.state.tokens.items()}

    @app.post("/login")
    async def login(request: Request) -> JSONResponse:
        data = await request.json()
        source = request.client.host  # 來源用連線位址認，不看請求裡自己填的欄位
        status, payload = attempt_login(
            app.state, data.get("帳號", ""), data.get("密碼", ""), source, app.state.clock())
        return JSONResponse(status_code=status, content=payload)

    @app.get("/whoami")
    def whoami_route(x_lab_token: str | None = Header(default=None)) -> JSONResponse:
        name = whoami(app.state, x_lab_token)
        if name is None:
            return JSONResponse(status_code=401, content={"訊息": "請先登入"})
        return JSONResponse(status_code=200, content={"帳號": name})

    return app


_app = None  # 第一次取用 app 時建好就存進來，之後都回同一個（取用兩次是同一個系統）


def __getattr__(name: str):  # PEP 562：uvicorn 的進入點（module:app）取用 app 時才建
    global _app
    if name == "app":        # 匯入時不建、不先算 600000 次雜湊；只建一次，取用幾次都回同一個
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
