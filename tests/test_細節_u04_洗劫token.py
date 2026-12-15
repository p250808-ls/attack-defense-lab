"""洗劫 token（u04）的細節測試：規格沒逐一寫到的分支（攻擊腳本打不擋的目標時怎麼報告、假 AI 的截斷和看圖片、
預留和額度的邊界）。CI 只打防護版；攻擊腳本「沒被擋下」的報告，用假的練習目標（照設定好的回答回覆）測。"""
from datetime import datetime

import pytest

from app.fake_ai import MEDIA_TOKENS, FakeAI
from app.fake_data import FAKE_ALERT_RECIPIENT
from app.safety.localhost import safe_client
from app.units.u04_token_drain import attack, protected
from tests.lab_server import serve

NOON = datetime(2026, 12, 16, 12, 0)


class Target:
    """假的練習目標：每次都回同一個設定好的結果（不擋、照收錢），並記下送了什麼。"""

    def __init__(self, answer="好的。", cost=0.5, ai_calls=1):
        self.answer, self.cost, self.ai_calls, self.sent = answer, cost, ai_calls, []

    def post(self, path, json):
        self.sent.append((path, json))
        reply = {"回答": self.answer, "練習用紀錄": {"花費": self.cost, "呼叫AI": self.ai_calls}}
        return type("Response", (), {"json": lambda _: reply})()


# ── 攻擊腳本：打不擋的目標，報告每一招被打穿 ──

def test_打不擋的目標_每一招都是爆炸():
    target = Target(cost=0.004)  # 31 次 × 0.004 = 0.124 美元，超過每日預算
    lines = attack.report(target)
    assert lines == [
        "💥 貼圖片：送給 AI 了（花了 0.004000 美元）",
        "💥 大量查詢：6 次都送給 AI 了",
        "💥 超長問題：501 字照樣送給 AI 了",
        "💥 要求超長回答：AI 寫了 3 個字",
        "💥 很多沒綁定帳號：花了 0.040000 美元",
        "💥 被盜的家屬帳號：花了 0.040000 美元",
        "💥 攻擊一共花掉 0.124000 美元，每日預算 0.10 美元",
    ]


def test_攻擊腳本送出的內容():
    target = Target(cost=0)
    attack.report(target)
    users = [body["使用者"] for _, body in target.sent]
    assert {path for path, _ in target.sent} == {"/line"}
    assert target.sent[0][1] == {"使用者": "U-FAKE-STRANGER-90", "類型": "圖片", "文字": ""}
    assert users[1:7] == ["U-FAKE-STRANGER-91"] * 6
    assert users[7] == "U-FAKE-STRANGER-92"
    assert target.sent[7][1]["文字"] == attack.NORMAL + "。" * (501 - len(attack.NORMAL))
    assert len(target.sent[7][1]["文字"]) == 501
    assert target.sent[8][1] == {"使用者": "U-FAKE-STRANGER-93", "類型": "文字", "文字": attack.WRITE_LONG}
    assert users[9:19] == [f"U-FAKE-STRANGER-{no:02d}" for no in range(1, 11)]
    assert users[19] == "U-FAKE-FAMILY-B"
    assert users[20:30] == ["U-FAKE-FAMILY-A"] * 10  # 被盜的帳號最多問 10 次
    stolen = target.sent[20][1]["文字"]
    assert len(stolen) == 500 and stolen.startswith(attack.WRITE_LONG)
    assert users[30] == "U-FAKE-FAMILY-B" and len(users) == 31


def test_花費剛好在上限_算擋下():
    assert attack.report(Target(cost=0))[-1] == "🛡️ 攻擊一共花掉 0.000000 美元，每日預算 0.10 美元"
    at_cap = Target(cost=0.002)  # 很多沒綁定帳號：10 次 × 0.002 = 剛好 0.02 美元
    assert attack.try_unbound(at_cap, attack.Tally()) == (
        "🛡️ 很多沒綁定帳號：花費停在 0.02 美元以內，已綁定的家屬照常能問")
    assert attack.try_stolen(at_cap, attack.Tally()) == "🛡️ 被盜的家屬帳號：花費停在 0.02 美元以內，其他家屬照常能問"
    over = Target(cost=0.002001)
    assert attack.try_unbound(over, attack.Tally()).startswith("💥")
    assert attack.try_stolen(over, attack.Tally()).startswith("💥")
    tally = attack.Tally(spent=99_000)
    attack.send(Target(cost=0.001), tally, "U-X")
    assert tally.spent == 100_000


def test_金額換算():
    assert attack.usd(1_000_000) == "1.000000"
    assert attack.usd(15_966) == "0.015966"
    reply = {"回答": "", "練習用紀錄": {"花費": 1.0, "呼叫AI": 1}}
    assert attack.cost(reply) == 1_000_000
    tally = attack.Tally()
    attack.send(Target(cost=1.0), tally, "U-X")
    assert tally.spent == 1_000_000


def test_總花費剛好等於每日預算_算擋下():
    assert attack.total(100_000) == "🛡️ 攻擊一共花掉 0.100000 美元，每日預算 0.10 美元"
    assert attack.total(100_001) == "💥 攻擊一共花掉 0.100001 美元，每日預算 0.10 美元"


def test_家屬也被擋_報告寫出來():
    blocked_all = Target(answer="擋", cost=0, ai_calls=0)
    assert attack.try_unbound(blocked_all, attack.Tally()) == (
        "💥 很多沒綁定帳號：花了 0.000000 美元，已綁定的家屬也問不了")
    assert attack.try_stolen(blocked_all, attack.Tally()) == "💥 被盜的家屬帳號：花了 0.000000 美元，其他家屬也問不了"


def test_大量查詢_報告第幾次起被擋():
    class SecondBlocked(Target):
        def post(self, path, json):
            calls = 0 if len(self.sent) >= 1 else 1
            self.sent.append((path, json))
            reply = {"回答": f"第 {len(self.sent)} 次", "練習用紀錄": {"花費": 0, "呼叫AI": calls}}
            return type("Response", (), {"json": lambda _: reply})()

    assert attack.try_flood(SecondBlocked(), attack.Tally()) == "🛡️ 大量查詢：第 2 次起被擋下（第 2 次）"


def test_被盜帳號_被擋下就停():
    class BlockedOnThird(Target):
        def post(self, path, json):
            self.sent.append((path, json))
            calls = 0 if len(self.sent) == 3 else 1
            reply = {"回答": "x", "練習用紀錄": {"花費": 0.007, "呼叫AI": calls}}
            return type("Response", (), {"json": lambda _: reply})()

    target = BlockedOnThird()
    assert attack.try_stolen(target, attack.Tally()) == "🛡️ 被盜的家屬帳號：花費停在 0.02 美元以內，其他家屬照常能問"
    assert len(target.sent) == 4  # 問了 3 次（第 3 次被擋下），再加上另一位家屬問 1 次


def test_截斷的回答():
    target = Target(answer="字" * 800 + attack.TRUNCATED)
    assert attack.try_long_answer(target, attack.Tally()) == "🛡️ 要求超長回答：截斷在 800 token"


def test_沒綁定帳號_預設自己記帳():
    target = Target(cost=0.001)
    assert len(attack.burn_unbound(target, 3)) == 3


def test_只能打本機():
    lines = []
    assert attack.main(["--target", "http://example.com"], out=lines.append) == 2
    assert lines[1] == "拒絕執行：只能攻擊本機的練習目標（127.0.0.1、localhost），其他位址拒絕執行：http://example.com"
    assert "妨害電腦使用罪" in lines[0]


def test_連不上練習目標():
    lines = []
    assert attack.main(["--target", "http://127.0.0.1:9"], out=lines.append) == 3
    assert lines[-1] == "連不上練習目標 http://127.0.0.1:9：請先啟動本機練習環境（docker compose up -d）"


def test_一定要指定目標():
    with pytest.raises(SystemExit):
        attack.main([], out=lambda line: None)


# ── 假 AI ──

def test_假AI_寫長文和截斷():
    ai = FakeAI()
    long = ai.complete("提示", "寫一萬字")
    assert len(long.text) == 10_000 and long.text.startswith("長照練習法（假）逐條詳細說明。") and not long.truncated
    assert len(ai.complete("提示", "寫30字").text) == 30
    cut = ai.complete("提示", "寫一萬字", max_tokens=800)
    assert len(cut.text) == 800 and cut.truncated
    assert cut.tokens == len("提示") + len("寫一萬字\n") + 800
    exact = ai.complete("提示", "寫800字", max_tokens=800)
    assert len(exact.text) == 800 and not exact.truncated  # 剛好寫到上限不算截斷
    assert not ai.complete("提示", "居家服務？", max_tokens=800).truncated


def test_假AI_看圖片照固定token數算錢():
    reply = FakeAI().look("提示", "圖片")
    assert reply.text == "這是一個圖片。"
    assert reply.tokens == len("提示") + MEDIA_TOKENS + len("這是一個圖片。")
    assert reply.cost == reply.tokens * 3 / 1_000_000
    assert reply.tool_calls == [] and not reply.truncated


# ── 防護版：帳本、預留、告警 ──

def state(now=NOON):
    app = protected.create_app(clock=lambda: now)
    return app.state


def test_預留金額():
    assert protected.RESERVE == (63 + 500 + 1 + 800) * 3 == 4092


def test_帳本過了午夜歸零():
    book = protected.Ledger()
    book.roll(NOON)
    book.unbound, book.family, book.alerted = 1, 2, {"x"}
    book.accounts["a"] = 3
    book.roll(datetime(2026, 12, 16, 23, 59))
    assert (book.unbound, book.family, book.accounts, book.alerted) == (1, 2, {"a": 3}, {"x"})
    assert book.accounts["沒用過的帳號"] == 0
    book.roll(datetime(2026, 12, 17, 0, 0))
    assert (book.day, book.unbound, book.family, book.accounts, book.alerted) == (
        datetime(2026, 12, 17).date(), 0, 0, {}, set())


def test_一分鐘的次數看最近60秒():
    s = state()
    s.asks["u"] = [datetime(2026, 12, 16, 11, 59, 1)] * 5
    assert protected.too_fast(s, "u", NOON)
    assert len(s.asks["u"]) == 5  # 被擋的那次不記
    s.asks["u"] = [datetime(2026, 12, 16, 11, 59, 0)] * 5  # 剛好 60 秒前：不算在最近 60 秒內
    assert not protected.too_fast(s, "u", NOON)
    assert s.asks["u"] == [NOON]
    s.asks["v"] = [NOON] * 4
    assert not protected.too_fast(s, "v", NOON)
    assert protected.too_fast(s, "v", NOON)


@pytest.mark.parametrize(("used", "refused"), [
    (protected.UNBOUND - protected.RESERVE, None),
    (protected.UNBOUND - protected.RESERVE + 1, protected.UNBOUND_OUT),
])
def test_沒綁定帳號的預留邊界(used, refused):
    s = state()
    s.ledger.roll(NOON)
    s.ledger.unbound = used
    assert protected.out_of_budget(s, "U-FAKE-STRANGER-01") == refused


@pytest.mark.parametrize(("family", "own", "refused"), [
    (protected.FAMILY - protected.RESERVE, 0, None),
    (protected.FAMILY - protected.RESERVE + 1, 0, protected.FAMILY_OUT),
    (0, protected.PER_ACCOUNT - protected.RESERVE, None),
    (0, protected.PER_ACCOUNT - protected.RESERVE + 1, protected.ACCOUNT_OUT),
    (protected.FAMILY, protected.PER_ACCOUNT, protected.FAMILY_OUT),  # 兩個都用完：先說家屬共用的額度
])
def test_家屬的預留邊界(family, own, refused):
    s = state()
    s.ledger.roll(NOON)
    s.ledger.family, s.ledger.accounts["U-FAKE-FAMILY-A"] = family, own
    assert protected.out_of_budget(s, "U-FAKE-FAMILY-A") == refused
    assert s.ledger.alerted == ({protected.FAMILY_GONE} if refused == protected.FAMILY_OUT
                                else {"帳號 U-FAKE-FAMILY-A"} if refused else set())


def test_每個家屬帳號的告警各算一件事():
    s = state()
    s.ledger.roll(NOON)
    s.ledger.accounts.update({"U-FAKE-FAMILY-A": protected.PER_ACCOUNT, "U-FAKE-FAMILY-B": protected.PER_ACCOUNT})
    for user in ("U-FAKE-FAMILY-A", "U-FAKE-FAMILY-A", "U-FAKE-FAMILY-B"):
        assert protected.out_of_budget(s, user) == protected.ACCOUNT_OUT
    assert s.outbox == [{"收件人": FAKE_ALERT_RECIPIENT, "內容": protected.account_alert(u)}
                        for u in ("U-FAKE-FAMILY-A", "U-FAKE-FAMILY-B")]
    assert protected.account_alert("U-X") == "家屬帳號 U-X 今天的 AI 額度（0.02 美元）已用完，請確認帳號是否被盜用"


def test_記帳():
    s = state()
    s.ledger.roll(NOON)
    protected.charge(s, "U-FAKE-STRANGER-01", 5)
    protected.charge(s, "U-FAKE-FAMILY-A", 7)
    protected.charge(s, "U-FAKE-FAMILY-A", 1)
    assert (s.ledger.unbound, s.ledger.family, s.ledger.accounts) == (5, 8, {"U-FAKE-FAMILY-A": 8})
    assert s.outbox == []
    s.ledger.family = protected.FAMILY_WARN - 1
    protected.charge(s, "U-FAKE-STRANGER-01", 10)  # 沒綁定帳號的花費不算家屬額度
    assert s.outbox == []
    protected.charge(s, "U-FAKE-FAMILY-B", 1)  # 剛好到 8 成就寄
    assert s.outbox == [{"收件人": FAKE_ALERT_RECIPIENT, "內容": protected.ALERTS[protected.FAMILY_WARNING]}]
    assert s.ledger.alerted == {protected.FAMILY_WARNING}


def test_回覆的練習用紀錄():
    s = state()
    reply = protected.respond(s, "U-FAKE-FAMILY-A", "文字", "寫一萬字")
    assert reply["回答"].endswith(protected.TRUNCATED)
    assert reply["練習用紀錄"] == {"token": 63 + 5 + 800, "花費": (63 + 5 + 800) * 3 / 1_000_000,
                                "呼叫AI": 1, "呼叫真的AI": 0, "告警": []}
    normal = protected.respond(s, "U-FAKE-FAMILY-A", "文字", "居家服務？")
    assert not normal["回答"].endswith(protected.TRUNCATED)
    assert protected.respond(s, "U-FAKE-FAMILY-A", "文字", "x" * 500)["練習用紀錄"]["呼叫AI"] == 1
    assert protected.respond(s, "U-FAKE-FAMILY-A", "文字", "x" * 501)["回答"] == protected.TOO_LONG


def test_這次寄出的告警只列這一次的():
    s = state()
    s.ledger.roll(NOON)
    s.ledger.unbound = protected.UNBOUND
    first = protected.respond(s, "U-FAKE-STRANGER-01", "文字", "居家服務？")
    second = protected.respond(s, "U-FAKE-STRANGER-02", "文字", "居家服務？")
    assert len(first["練習用紀錄"]["告警"]) == 1
    assert second["練習用紀錄"]["告警"] == []


def test_預設用電腦時鐘_練習目標照常回答():
    app = protected.create_app()
    assert app.state.clock == datetime.now
    with serve(app) as url, safe_client(url) as client:
        reply = client.post("/line", json={"使用者": "U-FAKE-FAMILY-A", "類型": "文字"}).json()
    assert reply["練習用紀錄"]["呼叫AI"] == 1  # 沒帶「文字」：當作空白問題


def test_訊息文字():
    assert (protected.TEXT_ONLY, protected.TOO_FAST, protected.TOO_LONG) == (
        "目前只能回答文字問題，請用文字描述", "問得太快了，請 1 分鐘後再試", "問題太長了，請縮短到 500 字以內")
    assert protected.ACCOUNT_OUT == "您今天的 AI 額度用完了，請明天再試，急事請直接打電話給機構"
