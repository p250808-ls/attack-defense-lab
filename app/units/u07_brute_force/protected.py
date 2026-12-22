"""暴力破解與撞庫的防護版（情境：照服紀錄系統的登入，接續 u01、u06）。

三道防護：
1. 每個帳號 15 分鐘內失敗 10 次就鎖住該帳號，鎖 15 分鐘（不管失敗來自哪個位址都算進同一個帳號）。
   帳號不存在時也照樣算、照樣鎖、回一模一樣的話（不重開 u06 的試帳號洞）。
   成功登入不會清掉該帳號的失敗次數。鎖定期間完全不檢查密碼，打對打錯都回一模一樣的話。
2. 帳號改用不照規則、至少 16 字的隨機強密碼、只存雜湊；設定密碼時擋掉照規則的、外洩清單裡的、少於 16 字的密碼。
   鎖住的帳號由督導在後台解鎖：解鎖者一律從登入代號查出（不讀內容裡自己填的名字），
   沒帶／無效回 401、不是該帳號的督導回 403；督導只能解自己管的照服員；解鎖後計數歸零；每次解鎖都留紀錄（不記密碼）。
   帳號和位址的過期失敗計數會被清掉（最多每分鐘掃一次），只是不再佔記憶體、不改變擋人行為。
3. u06 的「連線位址 15 分鐘 10 次就擋」照樣在：位址那一道（429）和帳號這一道（423）同時存在，兩道都成立時先回 429。

短時間內很多帳號被鎖才發一封彙總告警（10 分鐘內被鎖的帳號數達到 5 個就發一封，發後 10 分鐘冷卻，一天最多 6 封）。
正式迭代次數 600000（OWASP 建議值），沒有特別傳入時就是這個值；測試用參數 iterations 傳入較小值。
強密碼的明文只在執行時用 secrets 產生、交給呼叫端留著用（系統只存雜湊，原始碼裡不出現明文）。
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

from app.fake_data import (
    FAKE_ALERT_RECIPIENT,
    FAKE_CARE_ACCOUNTS,
    FAKE_COMMON_PASSWORDS,
)

WRONG_LOGIN = "帳號或密碼錯誤"
BLOCKED_SOURCE = "這個來源失敗太多次，暫時拒絕，請稍後再試"
LOCKED_ACCOUNT = "這個帳號失敗太多次，暫時鎖定，請找督導解鎖"
NO_PERMISSION = "你沒有權限解鎖這個帳號"
NOT_LOGGED_IN = "請先登入"  # 解鎖沒帶登入代號／代號無效時回這一句
WEAK_PASSWORD = "這個密碼太容易被猜到，請換一個"  # noqa: S105  這是給使用者看的錯誤訊息，不是密碼
SHORT_PASSWORD = "密碼不能少於 16 個字"  # noqa: S105  這是給使用者看的錯誤訊息，不是密碼
HASH_NAME = "sha256"  # pragma: no mutate（演算法名稱改掉會讓雜湊算不出來、整批測試爆掉）
ITERATIONS = 600000  # 沒有特別傳入時的正式迭代次數（OWASP 建議值）
DUMMY_SALT = b"lab-dummy-salt-for-missing-accounts"  # 帳號不存在時也拿它算一次雜湊，花一樣久
MIN_PASSWORD_LENGTH = 16  # 密碼至少這麼多字（資安強度，用測試釘住，不加 pragma）
RULE_PREFIX = "FAKE-PASSWORD-"  # u01 密碼的固定規則開頭；設定密碼時擋掉照這個規則的
THRESHOLD = 10  # 15 分鐘內失敗這麼多次就鎖（帳號）／擋（位址）
WINDOW = timedelta(minutes=15)  # 只看最近這段時間內的失敗次數
BLOCK = timedelta(minutes=15)  # 鎖／擋多久
SWEEP_INTERVAL = timedelta(minutes=1)  # 清理節流：距上次掃描滿這麼久（>= 60 秒）才再掃一次
ALERT_COUNT = 5  # 10 分鐘內被鎖的帳號數達到這麼多個就發一封彙總告警
ALERT_WINDOW = timedelta(minutes=10)  # 算「被鎖的帳號數」的視窗長度
ALERT_COOLDOWN = timedelta(minutes=10)  # 發一封後，從那封起算這麼久內不再發
ALERT_DAILY_MAX = 6  # 一天最多發幾封（台北時間每天 00:00 重算）
ALERT_TEXT = f"10 分鐘內有 {ALERT_COUNT} 個帳號被鎖定，可能正在被大量試密碼"
ALERT_LAST = "今天已到上限，之後不再寄，請看紀錄"


def fmt(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def password_hash(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(HASH_NAME, password.encode(), salt, iterations)


def password_rejection(candidate: str) -> str | None:
    """設定密碼時的內部檢查。回傳不通過的理由；通過回 None。沒有對外入口。"""
    if candidate.startswith(RULE_PREFIX):  # 照 u01 規則的、猜得到（先判，才會回「太容易被猜到」而不是長度）
        return WEAK_PASSWORD
    if candidate in FAKE_COMMON_PASSWORDS:  # 外洩清單／常見弱密碼、撞庫用得到（短的弱密碼也先回這一句）
        return WEAK_PASSWORD
    if len(candidate) < MIN_PASSWORD_LENGTH:
        return SHORT_PASSWORD
    return None


def new_strong_passwords() -> dict[str, str]:
    """執行時產生每個帳號的強密碼（不照規則、至少 16 字、不在外洩清單裡）。明文只回傳給呼叫端，系統只存雜湊。"""
    return {name: secrets.token_urlsafe(16) for name in FAKE_CARE_ACCOUNTS}


def managed_caregivers(supervisor: str) -> tuple[str, ...]:
    """這個督導管哪些照服員（照服員自己管不了任何人、不存在的帳號也回空的）。"""
    account = FAKE_CARE_ACCOUNTS.get(supervisor)
    if account is None:
        return ()
    return account["督導"]


@dataclass
class Guard:
    """每個帳號的失敗紀錄與鎖定、每個連線位址的失敗與擋下、彙總告警狀態、解鎖紀錄。過了午夜告警次數重算。"""
    day: date | None = None
    account_wrongs: dict[str, list[datetime]] = field(default_factory=lambda: defaultdict(list))
    account_locked_until: dict[str, datetime] = field(default_factory=dict)
    source_wrongs: dict[str, list[datetime]] = field(default_factory=lambda: defaultdict(list))
    source_blocked_until: dict[str, datetime] = field(default_factory=dict)
    locks: list[tuple[datetime, str]] = field(default_factory=list)
    last_alert: datetime | None = None
    alerts_today: int = 0
    unlock_log: list[str] = field(default_factory=list)
    last_sweep: datetime | None = None

    def roll(self, now: datetime) -> None:
        if now.date() != self.day:
            self.day, self.alerts_today, self.last_alert = now.date(), 0, None


def account_locked(state, name: str, now: datetime) -> bool:
    until = state.guard.account_locked_until.get(name)
    return until is not None and now < until


def source_blocked(state, source: str, now: datetime) -> bool:
    until = state.guard.source_blocked_until.get(source)
    return until is not None and now < until


def note_locked_for_alert(state, name: str, now: datetime) -> None:
    """某帳號被鎖時記一筆；10 分鐘內被鎖的帳號數達到門檻就發一封彙總（受冷卻和一天上限管）。"""
    guard = state.guard
    guard.roll(now)
    guard.locks.append((now, name))
    recent_accounts = {n for t, n in guard.locks if t > now - ALERT_WINDOW}
    if len(recent_accounts) < ALERT_COUNT:
        return
    if guard.last_alert is not None and now < guard.last_alert + ALERT_COOLDOWN:
        return  # 冷卻中，不再發
    if guard.alerts_today >= ALERT_DAILY_MAX:
        return  # 今天已經發滿了
    guard.alerts_today += 1
    guard.last_alert = now
    text = ALERT_LAST if guard.alerts_today == ALERT_DAILY_MAX else ALERT_TEXT
    state.outbox.append({"收件人": FAKE_ALERT_RECIPIENT, "內容": text})


def lock_account(state, name: str, now: datetime) -> None:
    """把某帳號標成鎖定，並處理彙總告警。"""
    state.guard.account_locked_until[name] = now + BLOCK
    note_locked_for_alert(state, name, now)


def record_account_wrong(state, name: str, now: datetime) -> bool:
    """記一次該帳號的登入失敗（只算最近 15 分鐘內）；回傳「是否因此被鎖」。帳號不存在的失敗一樣算。"""
    recent = [t for t in state.guard.account_wrongs[name] if t > now - WINDOW]
    recent.append(now)
    state.guard.account_wrongs[name] = recent
    if len(recent) < THRESHOLD:
        return False
    lock_account(state, name, now)
    return True


def record_source_wrong(state, source: str, now: datetime) -> bool:
    """記一次該連線位址的登入失敗（u06 的位址限制）；回傳「是否因此被擋」。"""
    recent = [t for t in state.guard.source_wrongs[source] if t > now - WINDOW]
    recent.append(now)
    state.guard.source_wrongs[source] = recent
    if len(recent) < THRESHOLD:
        return False
    state.guard.source_blocked_until[source] = now + BLOCK
    return True


def sweep(state, now: datetime) -> None:
    """清掉過期又沒在鎖定／被擋中的帳號和位址紀錄：只是不再佔記憶體，不改變擋人行為。
    一視同仁（不分帳號存不存在）；某筆最後一次失敗超過 15 分鐘、而且沒有在鎖定／被擋中，就刪掉。"""
    guard = state.guard
    for name, until in list(guard.account_locked_until.items()):
        if until <= now:  # 鎖定已到期：清掉鎖定標記
            del guard.account_locked_until[name]
    for name, times in list(guard.account_wrongs.items()):
        if name not in guard.account_locked_until and all(t <= now - WINDOW for t in times):
            del guard.account_wrongs[name]  # 過期又沒鎖定：刪
    for source, until in list(guard.source_blocked_until.items()):
        if until <= now:  # 位址封鎖已到期：清掉
            del guard.source_blocked_until[source]
    for source, times in list(guard.source_wrongs.items()):
        if source not in guard.source_blocked_until and all(t <= now - WINDOW for t in times):
            del guard.source_wrongs[source]  # 過期又沒被擋：刪
    # 告警用的「被鎖紀錄」只在 10 分鐘視窗內有用，視窗外的清掉（修補 locks 只增不減）
    guard.locks = [(t, name) for t, name in guard.locks if t > now - ALERT_WINDOW]


def password_ok(state, name: str, password: str) -> bool:
    """帳號密碼對不對。不管帳號存不存在都用一樣的設定剛好算一次密碼雜湊（接續 u06，花一樣久）。"""
    stored = state.hashes.get(name)
    if stored is None:
        password_hash(password, DUMMY_SALT, state.iterations)  # 帳號不存在也算一次，結果丟掉
        return False
    given = password_hash(password, state.salts[name], state.iterations)
    return hmac.compare_digest(given, stored)


def attempt_login(state, name: str, password: str, source: str, now: datetime) -> tuple[int, dict]:
    state.guard.roll(now)
    if state.guard.last_sweep is None or now - state.guard.last_sweep >= SWEEP_INTERVAL:
        sweep(state, now)  # 清理過期計數，最多每分鐘掃一次（間隔 >= 60 秒才掃）
        state.guard.last_sweep = now
    if source_blocked(state, source, now):  # 兩道都成立時先判位址（u06），被擋下的嘗試不算進帳號
        return 429, {"訊息": BLOCKED_SOURCE}
    if account_locked(state, name, now):  # 鎖定期間完全不檢查密碼，打對打錯都回這一句
        return 423, {"訊息": LOCKED_ACCOUNT}
    if not password_ok(state, name, password):
        src_blocked = record_source_wrong(state, source, now)
        acct_locked = record_account_wrong(state, name, now)
        if src_blocked:
            return 429, {"訊息": BLOCKED_SOURCE}
        if acct_locked:  # 帳號不存在、密碼錯誤都回這一句，分不出
            return 423, {"訊息": LOCKED_ACCOUNT}
        return 401, {"訊息": WRONG_LOGIN}
    return 200, {"登入代號": state.tokens[name]}  # 成功不清掉失敗次數


def unlock(state, token: str | None, target: str, source: str, now: datetime) -> tuple[int, dict]:
    """督導在後台替某帳號解鎖。操作者一律從登入代號查出（不讀內容裡自己填的名字）：
    沒帶／代號無效回 401；查出的人不是這個帳號的督導（照服員自己也算）回 403；兩種被擋下都留紀錄（不記密碼）。
    沒成功的請求（401／403）也算進「這個連線位址」的失敗計數（和登入共用 u06 那道，門檻一樣是 THRESHOLD），
    滿門檻就回 429、不再留紀錄，免得同一位址連打把真紀錄淹掉、記憶體一直長。
    解鎖成功（200）不算進位址失敗，而且可以「穿過」位址封鎖（成功只有真的管這個帳號的督導辦得到、每次都留紀錄）。"""
    state.guard.roll(now)
    actor = whoami(state, token)
    if actor is not None and target in managed_caregivers(actor):  # 解鎖成功：穿過位址封鎖、不算進位址失敗
        state.guard.account_locked_until.pop(target, None)
        state.guard.account_wrongs[target] = []  # 解鎖後計數歸零（即使原本還沒被鎖，也歸零）
        state.guard.unlock_log.append(f"{fmt(now)}，{actor} 解鎖 {target}")
        return 200, {"訊息": "已解鎖"}
    if source_blocked(state, source, now):  # 這個位址已經被擋：不收、也不再留紀錄
        return 429, {"訊息": BLOCKED_SOURCE}
    if record_source_wrong(state, source, now):  # 這一筆讓位址滿門檻：擋下、不留紀錄
        return 429, {"訊息": BLOCKED_SOURCE}
    if actor is None:  # 沒帶登入代號或代號無效：當作沒登入，不讀內容裡自己填的督導名字
        state.guard.unlock_log.append(f"{fmt(now)}，未登入的請求想解鎖 {target}，被擋（沒有登入）")
        return 401, {"訊息": NOT_LOGGED_IN}
    state.guard.unlock_log.append(f"{fmt(now)}，{actor} 想解鎖 {target}，被擋（沒有權限）")
    return 403, {"訊息": NO_PERMISSION}


def whoami(state, token: str | None) -> str | None:
    return state.accounts.get(token)  # type: ignore[arg-type]  沒帶登入代號（None）也查不到


def create_app(clock: Callable[[], datetime] = datetime.now, iterations: int = ITERATIONS,
               passwords: dict[str, str] | None = None) -> FastAPI:
    app = FastAPI(title="暴力破解：照服紀錄系統登入（防護版）")  # pragma: no mutate（只是說明文件的標題）
    pw = passwords if passwords is not None else new_strong_passwords()
    app.state.clock = clock
    app.state.iterations = iterations
    app.state.guard = Guard()
    app.state.outbox = []
    # 每個帳號一個 16 位元組的隨機鹽、只存雜湊（明文不留在 state 裡，用完就丟）
    app.state.salts = {name: secrets.token_bytes(16) for name in FAKE_CARE_ACCOUNTS}
    app.state.hashes = {name: password_hash(pw[name], app.state.salts[name], iterations)
                        for name in FAKE_CARE_ACCOUNTS}
    # 每個帳號一個隨機登入代號（猜不到；不會過期，被偷的攻防留到「登入狀態被偷」那題）
    app.state.tokens = {name: secrets.token_urlsafe(16) for name in FAKE_CARE_ACCOUNTS}
    app.state.accounts = {token: name for name, token in app.state.tokens.items()}

    @app.post("/login")
    async def login(request: Request) -> JSONResponse:
        data = await request.json()
        source = request.client.host  # 來源用連線位址認，不看請求裡自己填的欄位
        status, payload = attempt_login(
            app.state, data.get("帳號", ""), data.get("密碼", ""), source, app.state.clock())
        return JSONResponse(status_code=status, content=payload)

    @app.post("/unlock")
    async def unlock_route(request: Request,
                           x_lab_token: str | None = Header(default=None)) -> JSONResponse:
        data = await request.json()  # 只讀「帳號」要解誰；操作者一律認登入代號，不讀內容裡的「督導」
        status, payload = unlock(
            app.state, x_lab_token, data.get("帳號", ""), request.client.host, app.state.clock())
        return JSONResponse(status_code=status, content=payload)

    @app.get("/whoami")
    def whoami_route(x_lab_token: str | None = Header(default=None)) -> JSONResponse:
        name = whoami(app.state, x_lab_token)
        if name is None:
            return JSONResponse(status_code=401, content={"訊息": NOT_LOGGED_IN})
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
