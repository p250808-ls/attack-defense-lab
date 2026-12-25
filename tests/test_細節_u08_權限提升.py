"""u08 權限提升的細節測試：補規格沒直接覆蓋到的角落（啟用的拒絕路徑、登入失敗、攻擊腳本的分支、登入代號強度），
讓變異測試不會有「改壞也沒人發現」的漏。只打防護版，不碰漏洞版。

CI 不打漏洞版，所以「攻擊成功」的分支用假的連線物件測（不是真的漏洞版，也不連網路）。
"""
from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_SYSTEM_ADMIN
from app.units.u08_privilege_escalation import attack, protected

ADMIN = "系統管理員"


# ── 防護版的規則函式 ──

def test_角色從督導欄位推出():
    accounts = protected.new_accounts()
    assert accounts["照服員 A"]["角色"] == "照服員"
    assert accounts["甲據點督導"]["角色"] == "督導"
    assert accounts[ADMIN]["角色"] == protected.ADMIN_ROLE


def test_非管理員啟用帳號也被擋():
    accounts = protected.new_accounts()
    assert protected.enable_account(accounts, accounts["照服員 A"], "照服員 B") == (
        403, {"訊息": protected.ONLY_ADMIN_ENABLE})


def test_沒登入不能啟用帳號():
    accounts = protected.new_accounts()
    assert protected.enable_account(accounts, None, "照服員 B") == (401, {"訊息": protected.LOGIN_FIRST})


def test_管理員啟用不存在的帳號回404():
    accounts = protected.new_accounts()
    assert protected.enable_account(accounts, accounts[ADMIN], "沒有這個人") == (404, {"訊息": protected.NOT_FOUND})


def test_管理員把停用中的帳號重新啟用():
    accounts = protected.new_accounts()
    accounts["照服員 B"]["狀態"] = protected.INACTIVE
    assert protected.enable_account(accounts, accounts[ADMIN], "照服員 B") == (200, {"訊息": protected.ENABLED_OK})
    assert accounts["照服員 B"]["狀態"] == protected.ACTIVE


def test_登入密碼錯誤或帳號不存在都回同一句():
    accounts = protected.new_accounts()
    logins = protected.new_logins(accounts)
    assert protected.log_in(accounts, logins, "照服員 A", "錯的密碼") == (401, {"訊息": protected.WRONG_LOGIN})
    assert protected.log_in(accounts, logins, "沒這個人", "x") == (401, {"訊息": protected.WRONG_LOGIN})


def test_每個帳號的登入代號都是22字():
    # 登入代號長度是資安強度，釘住實際值（token_urlsafe(16) → 22 字）：改短或改長了這裡要變紅
    app = protected.create_app()
    assert app.state.logins
    assert all(len(token) == 22 for token in app.state.logins)


# ── 攻擊腳本：用假的連線物件模擬「沒有防護」的回應 ──

class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


class FakeClient:
    """記下攻擊腳本送了什麼；回應照建構時給的規則（依帳號決定）。"""

    def __init__(self, reply):
        self.sent = []
        self._reply = reply

    def post(self, path, json):
        self.sent.append((path, json))
        return self._reply(json["帳號"])


def test_查密碼_管理員和一般帳號都查得到():
    assert attack._password(ADMIN) == FAKE_SYSTEM_ADMIN["密碼"]
    assert attack._password("照服員 A") == FAKE_CARE_ACCOUNTS["照服員 A"]["密碼"]


def test_停用成功時回報招式和被停用的帳號():
    client = FakeClient(lambda target: FakeResponse(200, {"訊息": "已停用帳號"}))
    assert attack._try("照服員停用照服員 B", client, "照服員 B") == attack.Outcome(
        "照服員停用照服員 B", True, "攻擊成功，「照服員 B」被停用")
    assert attack.describe(attack._try("招式", client, "照服員 B")).startswith("💥")
    assert client.sent[0] == ("/accounts/disable", {"帳號": "照服員 B"})


def test_被擋下時回報沒成功和原因():
    client = FakeClient(lambda target: FakeResponse(403, {"訊息": "只有系統管理員可以停用帳號"}))
    assert attack._try("照服員停用照服員 B", client, "照服員 B") == attack.Outcome(
        "照服員停用照服員 B", False, "被擋下（只有系統管理員可以停用帳號）")


def test_訊息函式_沒有訊息欄位或不是物件時用回應代碼():
    assert attack._message(FakeResponse(404, {})) == "404"            # dict 但沒有「訊息」→ 用回應代碼
    assert attack._message(FakeResponse(500, ["不是物件"])) == "500"    # 不是物件 → 用回應代碼
    assert attack._message(FakeResponse(403, {"訊息": "被擋下"})) == "被擋下"


def test_連續停用只成功一個也算成功():
    # TARGETS 三個裡只有「照服員 B」會成功 → disabled==1 → 仍算攻擊成功（釘住 >0，不是 >1）
    client = FakeClient(lambda target: FakeResponse(200, {"訊息": "已停用帳號"}) if target == "照服員 B"
                        else FakeResponse(403, {"訊息": "只有系統管理員可以停用帳號"}))
    assert attack.sweep(client) == attack.Outcome("連續停用多個帳號", True, "成功停用 1 個")


def test_都擋下時連續停用回報成功0個():
    client = FakeClient(lambda target: FakeResponse(403, {"訊息": "只有系統管理員可以停用帳號"}))
    assert attack.sweep(client) == attack.Outcome("連續停用多個帳號", False, "成功停用 0 個")


def test_一定要指定目標():
    import pytest
    with pytest.raises(SystemExit):
        attack.main([], out=lambda line: None)


def test_攻擊腳本拒絕非本機位址():
    lines = []
    assert attack.main(["--target", "http://evil.example.com"], out=lines.append) == 2
    assert any("拒絕執行" in line for line in lines)
    assert "妨害電腦使用罪" in lines[0]


def test_攻擊腳本連不上練習目標():
    lines = []
    assert attack.main(["--target", "http://127.0.0.1:1"], out=lines.append) == 3
    assert any("連不上" in line for line in lines)
