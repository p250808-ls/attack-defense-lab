"""把 specs/u05_時間差猜簽章.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。

時間由規格的「假設 現在是……」決定（假時鐘），不用電腦時鐘；每個場景用全新的防護版。
送錯的次數、被擋下的狀態直接寫進防護版的帳本，不真的量回應時間。
攻擊手法用「對到第幾個字」當時間的替身（會洩漏的比對 / 固定時間的比對），不碰電腦時鐘、不啟動漏洞版。
「扮演 LINE」的部分（簽出正確簽章）用頻道密鑰，只有這個測試知道；攻擊腳本不知道。
"""
import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta

from pytest_bdd import given, parsers, scenarios, then, when
from starlette.testclient import TestClient

from app.fake_data import FAKE_INTERCEPTED_SIGNATURE, FAKE_INTERCEPTED_WEBHOOK
from app.fake_data import FAKE_LINE_CHANNEL_KEY as KEY
from app.units.u05_timing_guess_code import attack, protected

scenarios("../specs/u05_時間差猜簽章.feature")

ADDR = r"(?P<addr>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
WRONG_SIG = "A" * 44  # 一個格式合法但不對的簽章
USERS = {"家屬甲": "U-FAKE-FAMILY-A", "家屬乙": "U-FAKE-FAMILY-B"}


def sign(body: bytes) -> str:
    return base64.b64encode(hmac.new(KEY.encode(), body, hashlib.sha256).digest()).decode()


def booking_webhook(user: str, text: str, event_id: str) -> tuple[bytes, str]:
    """扮演 LINE：做一則「家屬傳預約訊息」的通知，用頻道密鑰簽出正確簽章。"""
    body = json.dumps({
        "destination": "U-FAKE-OFFICIAL-ACCOUNT",
        "events": [{"type": "message", "mode": "active", "timestamp": 1797638400000,
                    "webhookEventId": event_id, "deliveryContext": {"isRedelivery": False},
                    "source": {"type": "user", "userId": user},
                    "message": {"type": "text", "id": "100001", "text": text}}],
    }, ensure_ascii=False).encode()
    return body, sign(body)


def when_time(world) -> datetime:
    return world["now"]


def send(world, source: str, body: bytes, signature: str) -> None:
    code, payload = protected.receive(world["app"].state, body, signature, source, when_time(world))
    world["responses"].append((code, payload.get("訊息", "")))


def send_wrong(world, source: str) -> None:
    body, _ = booking_webhook("U-FAKE-FAMILY-A", "預約 2026-12-20 居家服務", "01FORGED0000000000000000001")
    send(world, source, body, WRONG_SIG)


def send_booking(world, source: str, who: str, text: str) -> None:
    body, signature = booking_webhook(USERS[who], text, f"01REAL{abs(hash((who, text))) % 10**20:020d}")
    send(world, source, body, signature)


def last(world) -> tuple[int, str]:
    return world["responses"][-1]


# ── 共用 world ──

def _fresh(world):
    world.setdefault("now", datetime(2026, 12, 16, 10, 0))
    if "app" not in world:
        world["app"] = protected.create_app(clock=lambda: world["now"])
        world["responses"] = []


# pytest-bdd 的 world：用一個 dict fixture
import pytest  # noqa: E402


@pytest.fixture
def world():
    return {}


# ── 假設 ──

@given(parsers.re(r"現在是「(?P<when>.+)」"))
def _now(world, when):
    world["now"] = datetime.strptime(when, "%Y-%m-%d %H:%M")
    _fresh(world)


@given(parsers.re(r"同一個連線位址 15 分鐘內送錯簽章「(?P<n>\d+)」次就擋下，"
                  r"擋「(?P<block>\d+)」分鐘，送對的不會清掉送錯的次數"))
def _limits(world, n, block):
    _fresh(world)
    assert protected.THRESHOLD == int(n)
    assert protected.BLOCK == timedelta(minutes=int(block))


@given("有一個會洩漏「對到第幾個字」的簽章比對")
def _leaky(world):
    world["oracle"] = attack.leaky_oracle(FAKE_INTERCEPTED_SIGNATURE)


@given("有一個固定時間的簽章比對（只回報「對 / 不對」，不洩漏對到第幾個字）")
def _consttime(world):
    world["oracle"] = attack.consttime_oracle(FAKE_INTERCEPTED_SIGNATURE)


@given(parsers.re(r"連線位址「" + ADDR + r"」在 15 分鐘內已經送錯簽章「(?P<n>\d+)」次"))
def _wrong_recent(world, addr, n):
    _fresh(world)
    world["app"].state.guard.wrongs[addr] = [world["now"]] * int(n)


@given(parsers.re(r"連線位址「" + ADDR + r"」在「(?P<when>.+)」送錯簽章「(?P<n>\d+)」次"))
def _wrong_at(world, addr, when, n):
    _fresh(world)
    world["app"].state.guard.wrongs[addr] = [datetime.strptime(when, "%Y-%m-%d %H:%M")] * int(n)


@given(parsers.re(r"連線位址「" + ADDR + r"」在「(?P<when>.+)」已經送錯「(?P<n>\d+)」次被擋下"))
def _blocked(world, addr, when, n):
    _fresh(world)
    moment = datetime.strptime(when, "%Y-%m-%d %H:%M")
    world["app"].state.guard.wrongs[addr] = [moment] * int(n)
    world["app"].state.guard.blocked_until[addr] = moment + protected.BLOCK


@given(parsers.re(r"LINE 已經從連線位址「" + ADDR
                  + r"」送過攔截到的那則通知，預約清單有「(?P<n>\d+)」筆預約"))
def _line_sent_intercepted(world, addr, n):
    _fresh(world)
    send(world, addr, FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_INTERCEPTED_SIGNATURE)
    assert len(world["app"].state.bookings) == int(n)
    world["responses"] = []  # 這是「假設」，不算進被檢查的回應


# ── 當 ──

@when("攻擊腳本靠這個比對，一個字一個字猜攔截到那則通知的簽章")
def _crack(world):
    world["guess"], world["queries"] = attack.crack(world["oracle"], len(FAKE_INTERCEPTED_SIGNATURE))


@when("防護版驗一次簽章")
def _verify_once(world, monkeypatch):
    _fresh(world)
    calls = []
    real = protected.hmac.compare_digest
    monkeypatch.setattr(protected.hmac, "compare_digest", lambda a, b: calls.append((a, b)) or real(a, b))
    protected.verify(FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_INTERCEPTED_SIGNATURE, KEY)
    world["spy_calls"] = calls


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再送一次錯簽章$"))
def _one_wrong(world, addr):
    send_wrong(world, addr)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再送錯「(?P<n>\d+)」次"))
def _n_wrong(world, addr, n):
    for _ in range(int(n)):
        send_wrong(world, addr)


@when(parsers.re(r"連線位址「" + ADDR + r"」再送錯簽章「(?P<n>\d+)」次"))
def _n_wrong2(world, addr, n):
    for _ in range(int(n)):
        send_wrong(world, addr)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」重送一次攔截到的合法通知（簽章正確）"))
def _replay(world, addr):
    send(world, addr, FAKE_INTERCEPTED_WEBHOOK.encode(), FAKE_INTERCEPTED_SIGNATURE)


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」再送一次錯簽章，並在請求標頭謊報自己是「(?P<claim>[\d.]+)」"))
def _wrong_with_lie(world, addr, claim):
    # 真的走 HTTP 路由：連線位址是 addr，但標頭謊報成 claim。路由要用連線位址認，不可以信任這些標頭。
    body, _ = booking_webhook("U-FAKE-FAMILY-A", "預約 2026-12-20 居家服務", "01FORGED0000000000000000001")
    client = TestClient(world["app"], client=(addr, 54321))
    reply = client.post("/webhook", content=body, headers={
        protected.SIGNATURE_HEADER: WRONG_SIG,
        "X-Forwarded-For": claim, "X-Real-IP": claim, "Forwarded": f"for={claim}"})
    world["responses"].append((reply.status_code, reply.json().get("訊息", "")))


@when(parsers.re(r"攻擊者從連線位址「" + ADDR + r"」送來一則簽章正確的通知"))
def _attacker_correct(world, addr):
    send_booking(world, addr, "家屬甲", "預約 2026-12-20 居家服務")


@when(parsers.re(r"現在變成「(?P<when>.+)」"))
def _later(world, when):
    world["now"] = datetime.strptime(when, "%Y-%m-%d %H:%M")


@when(parsers.re(r"LINE 從連線位址「" + ADDR + r"」送來家屬甲的「(?P<text>.+)」，簽章正確$"))
def _line_booking(world, addr, text):
    send_booking(world, addr, "家屬甲", text)


@when(parsers.re(r"攻擊者用「(?P<accounts>\d+)」個不同的連線位址，每個位址各送錯簽章「(?P<each>\d+)」次"))
def _spread(world, accounts, each):
    world["spread_last"] = {}
    for i in range(int(accounts)):
        addr = f"198.51.100.{i + 1}"
        for _ in range(int(each)):
            send_wrong(world, addr)
        world["spread_last"][addr] = last(world)


@when("我分別用「會洩漏的比對」和「固定時間的比對」各跑一次猜簽章")
def _report(world):
    world["report"] = attack.report(FAKE_INTERCEPTED_SIGNATURE)


# ── 那麼 ──

@then(parsers.re(r"攻擊腳本猜出的簽章就是正確簽章「(?P<sig>.+)」"))
def _guessed(world, sig):
    assert world["guess"] == sig


@then("攻擊腳本從頭到尾沒有用到頻道密鑰")
def _no_key(world):
    from pathlib import Path
    source = Path("app/units/u05_timing_guess_code/attack.py").read_text(encoding="utf-8")
    assert "FAKE_LINE_CHANNEL_KEY" not in source
    assert FAKE_INTERCEPTED_SIGNATURE not in source


@then(parsers.re(r"攻擊腳本一共問了「(?P<n>\d+)」次"))
def _queries(world, n):
    assert world["queries"] == int(n)


@then(parsers.re(r"攻擊腳本問了「(?P<n>\d+)」次都問不出進展，猜不出正確簽章"))
def _no_progress(world, n):
    assert world["guess"] is None
    assert world["queries"] == int(n)


@then("它用的是固定時間的比對函式（hmac.compare_digest）")
def _used_compare_digest(world):
    assert world["spy_calls"]


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」$"))
def _code_msg(world, code, msg):
    assert last(world) == (int(code), msg)


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」$"))
def _code(world, code):
    assert last(world)[0] == int(code)


@then(parsers.re(r"回應代碼是「(?P<code>\d+)」，預約清單有「(?P<n>\d+)」筆預約"))
def _code_bookings(world, code, n):
    assert last(world)[0] == int(code)
    assert len(world["app"].state.bookings) == int(n)


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」"))
def _nth(world, no, code, msg):
    assert world["responses"][int(no) - 1] == (int(code), msg)


@then(parsers.re(r"第 (?P<no>\d+) 個回應代碼是「(?P<code>\d+)」$"))
def _nth_code(world, no, code):
    assert world["responses"][int(no) - 1][0] == int(code)


@then(parsers.re(r"最後一次的回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」"))
def _final(world, code, msg):
    assert last(world) == (int(code), msg)


@then(parsers.re(r"預約清單有「(?P<n>\d+)」筆預約$"))
def _bookings(world, n):
    assert len(world["app"].state.bookings) == int(n)


@then(parsers.re(r"預約清單有「(?P<n>\d+)」筆預約，預約人是「(?P<who>.+)」"))
def _bookings_who(world, n, who):
    bookings = world["app"].state.bookings
    assert len(bookings) == int(n)
    assert all(b["預約人"] == who for b in bookings)




@then(parsers.re(r"(今天)?一共寄出「(?P<n>\d+)」封告警給「(?P<to>.+)」，內容是「(?P<text>.+)」"))
def _alerts(world, n, to, text):
    outbox = world["app"].state.outbox
    assert outbox == [{"收件人": to, "內容": text}] * int(n)


@then(parsers.re(r"被擋下的位址有「(?P<n>\d+)」個，每個位址最後一次的回應代碼是「(?P<code>\d+)」，訊息是「(?P<msg>.+)」"))
def _none_blocked(world, n, code, msg):
    blocked = [a for a, until in world["app"].state.guard.blocked_until.items() if world["now"] < until]
    assert len(blocked) == int(n)
    assert all(r == (int(code), msg) for r in world["spread_last"].values())


@then(parsers.re(r"靠固定時間的比對，攻擊腳本問了「(?P<n>\d+)」次都問不出進展，猜不出簽章"))
def _consttime_fail(world, n):
    guess, queries = attack.crack(attack.consttime_oracle(FAKE_INTERCEPTED_SIGNATURE), len(FAKE_INTERCEPTED_SIGNATURE))
    assert guess is None
    assert queries == int(n)


@then(parsers.re(r"報告裡有「(?P<line>.+)」"))
def _report_has(world, line):
    assert line in world["report"], "\n".join(world["report"])
