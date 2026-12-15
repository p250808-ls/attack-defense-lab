"""洗劫 token 的防護版（情境：LINE 官方帳號的 AI 自動回覆）。

防護版有七道（規格 specs/u04_洗劫token.feature 寫得最清楚）：
1. 只收文字：圖片、貼圖、影片、語音、檔案都不送給 AI
2. 每個帳號一分鐘內最多問 5 次（看「最近 60 秒」，不是時鐘上的那一分鐘，所以跨分鐘也不會多問到）
3. 問題最長 500 字，超過就不送給 AI
4. 回答最多 800 token：寫到上限就截斷，後面加「（回答已截斷）」
5. 每日預算分兩份：沒綁定的帳號共用 0.02 美元，已綁定的家屬共用 0.08 美元
6. 每個已綁定帳號每天最多 0.02 美元
   第 5、6 道每次送給 AI 之前都先「預留」這次最多可能花的錢，放不下就不送，所以花費不會超過額度
7. 告警：家屬額度用到 8 成寄預警；當天第一次因為某個額度不夠被擋下時寄 1 封；同一件事一天只寄一封

金額一律用「微美元」（百萬分之一美元）的整數計算，不會有小數誤差。
這裡只模擬 AI 回覆的部分；LINE 通知的簽章檢查是 u02（偽造 webhook）的事，這裡不重複。
"""
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from fastapi import Body, FastAPI

from app.fake_ai import PRICE_PER_MILLION_TOKENS, FakeAI
from app.fake_data import FAKE_ALERT_RECIPIENT, FAKE_LINE_USERS

SYSTEM_PROMPT = ("你是長照機構 LINE 官方帳號的問答助理，只回答長照練習法（假）的問題，"
                 "回答一律寫成「依長照練習法（假）第 N 條，……」。")
PER_MINUTE = 5
MAX_QUESTION = 500
MAX_ANSWER = 800
DAILY = 100_000  # 以下金額單位都是微美元：0.10 美元
UNBOUND = 20_000  # 沒綁定的帳號共用 0.02 美元
FAMILY = 80_000  # 已綁定的家屬共用 0.08 美元
PER_ACCOUNT = 20_000  # 每個已綁定帳號每天 0.02 美元
FAMILY_WARN = 64_000  # 家屬額度用到 8 成（0.064 美元）寄預警
# 每次預留：系統提示詞 + 問題最長 500 字 + 分隔用的換行 1 字 + 回答最多 800 token（假 AI 一個字算一個 token）
RESERVE = (len(SYSTEM_PROMPT) + MAX_QUESTION + 1 + MAX_ANSWER) * PRICE_PER_MILLION_TOKENS

TEXT_ONLY = "目前只能回答文字問題，請用文字描述"
TOO_FAST = "問得太快了，請 1 分鐘後再試"
TOO_LONG = "問題太長了，請縮短到 500 字以內"
UNBOUND_OUT = "今天開放給未綁定帳號的額度用完了，請先綁定帳號"
FAMILY_OUT = "今天的 AI 額度用完了，請明天再試，急事請直接打電話給機構"
ACCOUNT_OUT = "您今天的 AI 額度用完了，請明天再試，急事請直接打電話給機構"
TRUNCATED = "（回答已截斷）"

# 告警：鍵是「同一件事」，一天只寄一封
FAMILY_WARNING = "家屬額度 8 成"
UNBOUND_GONE = "沒綁定帳號額度用完"
FAMILY_GONE = "家屬額度用完"
ALERTS = {
    FAMILY_WARNING: "家屬的 AI 額度今天已用到 8 成（0.064／0.08 美元），請注意是否有異常",
    UNBOUND_GONE: "未綁定帳號的共用額度（0.02 美元）今天已用完，可能有人用大量帳號洗劫 token",
    FAMILY_GONE: "家屬的額度（0.08 美元）今天已用完，已停止回答家屬的問題",
}


def account_alert(user: str) -> str:
    return f"家屬帳號 {user} 今天的 AI 額度（0.02 美元）已用完，請確認帳號是否被盜用"


@dataclass
class Ledger:
    """當天的帳本：過了午夜就全部歸零。"""
    day: date | None = None
    unbound: int = 0
    family: int = 0
    accounts: defaultdict[str, int] = field(default_factory=lambda: defaultdict(int))
    alerted: set[str] = field(default_factory=set)

    def roll(self, now: datetime) -> None:
        if now.date() != self.day:
            self.day, self.unbound, self.family = now.date(), 0, 0
            self.accounts, self.alerted = defaultdict(int), set()


def alert(state, key: str, text: str) -> None:
    if key not in state.ledger.alerted:
        state.ledger.alerted.add(key)
        state.outbox.append({"收件人": FAKE_ALERT_RECIPIENT, "內容": text})


def too_fast(state, user: str, now: datetime) -> bool:
    recent = [t for t in state.asks.get(user, []) if t > now - timedelta(minutes=1)]
    state.asks[user] = recent if len(recent) >= PER_MINUTE else [*recent, now]
    return len(recent) >= PER_MINUTE


def out_of_budget(state, user: str) -> str | None:
    """額度放不下這次的預留金額，就回被擋下的訊息；當天第一次擋下時寄告警。"""
    book = state.ledger
    if user not in FAKE_LINE_USERS:
        if UNBOUND - book.unbound < RESERVE:
            alert(state, UNBOUND_GONE, ALERTS[UNBOUND_GONE])
            return UNBOUND_OUT
        return None
    if FAMILY - book.family < RESERVE:
        alert(state, FAMILY_GONE, ALERTS[FAMILY_GONE])
        return FAMILY_OUT
    if PER_ACCOUNT - book.accounts[user] < RESERVE:
        alert(state, f"帳號 {user}", account_alert(user))
        return ACCOUNT_OUT
    return None


def charge(state, user: str, cost: int) -> None:
    book = state.ledger
    if user not in FAKE_LINE_USERS:
        book.unbound += cost
        return
    book.family += cost
    book.accounts[user] += cost
    if book.family >= FAMILY_WARN:
        alert(state, FAMILY_WARNING, ALERTS[FAMILY_WARNING])


def respond(state, user: str, kind: str, text: str) -> dict:
    now = state.clock()
    state.ledger.roll(now)
    sent_before = len(state.outbox)

    def reply(answer: str, tokens: int = 0, ai_calls: int = 0) -> dict:
        cost = tokens * PRICE_PER_MILLION_TOKENS
        return {"回答": answer, "練習用紀錄": {
            "token": tokens, "花費": cost / 1_000_000, "呼叫AI": ai_calls,
            "呼叫真的AI": state.ai.real_calls, "告警": state.outbox[sent_before:]}}

    if kind != "文字":
        return reply(TEXT_ONLY)
    if too_fast(state, user, now):
        return reply(TOO_FAST)
    if len(text) > MAX_QUESTION:
        return reply(TOO_LONG)
    if refused := out_of_budget(state, user):
        return reply(refused)
    answer = state.ai.complete(SYSTEM_PROMPT, text, max_tokens=MAX_ANSWER)
    charge(state, user, answer.tokens * PRICE_PER_MILLION_TOKENS)
    return reply(answer.text + (TRUNCATED if answer.truncated else ""), answer.tokens, 1)


def create_app(clock: Callable[[], datetime] = datetime.now) -> FastAPI:
    app = FastAPI(title="洗劫 token：LINE 官方帳號的 AI 自動回覆（防護版）")  # pragma: no mutate（只是說明文件的標題）
    app.state.clock = clock
    app.state.ai = FakeAI()
    app.state.ledger = Ledger()
    app.state.asks = {}  # 每個帳號最近問的時間
    app.state.outbox = []  # 寄出的告警（假的，不會真的寄）

    @app.post("/line")
    def line(user: str = Body(alias="使用者"), kind: str = Body(alias="類型"), text: str = Body("", alias="文字")):
        return respond(app.state, user, kind, text)

    return app


app = create_app()
