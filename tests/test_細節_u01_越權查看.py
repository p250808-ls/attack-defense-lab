"""越權查看的細節（由 AI 維護）：防護版規則的其他分支，以及攻擊腳本「攻擊成功」時怎麼報告。

CI 不打漏洞版，所以「攻擊成功」的分支用假的連線物件測（不是真的漏洞版，也不連網路）。
"""
from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_CARE_RECORDS
from app.units.u01_idor import attack, protected
from tests.lab_server import serve

A, B = FAKE_CARE_ACCOUNTS["照服員 A"], FAKE_CARE_ACCOUNTS["照服員 B"]
SUP1, SUP2 = FAKE_CARE_ACCOUNTS["甲據點督導"], FAKE_CARE_ACCOUNTS["乙據點督導"]
A_FIRST = next(r["編號"] for r in FAKE_CARE_RECORDS if r["照服員"] == "照服員 A")


def test_沒登入_列表修改刪除都要先登入():
    store = protected.new_store()
    assert protected.list_records(store, None) == (401, {"訊息": "請先登入"})
    assert protected.update_record(store, None, A_FIRST, "x") == (401, {"訊息": "請先登入"})
    assert protected.delete_record(store, None, A_FIRST) == (401, {"訊息": "請先登入"})


def test_督導看得到但不能改照服員的紀錄():
    store = protected.new_store()
    assert protected.read_record(store, SUP1, A_FIRST)[0] == 200
    assert protected.update_record(store, SUP1, A_FIRST, "督導改的") == (
        403, {"訊息": "只有負責的照服員可以修改這筆紀錄"})
    assert store[A_FIRST]["內容"] == "協助用餐，食慾普通"


def test_自己的紀錄也不能刪():
    store = protected.new_store()
    assert protected.delete_record(store, A, A_FIRST) == (403, {"訊息": "照服紀錄不能刪除"})
    assert A_FIRST in store


def test_督導的列表只有自己督導的照服員():
    store = protected.new_store()
    status, listed = protected.list_records(store, SUP1)
    assert status == 200 and len(listed) == 5
    assert [r["日期"] for r in listed] == sorted(r["日期"] for r in listed)
    assert protected.list_records(store, SUP1, "照服員 B")[1] == [
        protected.show(r) for r in sorted(store.values(), key=lambda r: r["日期"]) if r["照服員"] == "照服員 B"]
    assert protected.list_records(store, SUP2) == (200, [])
    assert protected.list_records(store, B)[1][0]["內容"] == "協助沐浴，皮膚狀況正常"


def test_回應不給看流水號():
    assert "流水號" not in protected.show(FAKE_CARE_RECORDS[0])


# ── 攻擊腳本：用假的連線物件模擬「沒有防護」的回應 ──

class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


class FakeClient:
    """記下攻擊腳本送了什麼；回應照建構時給的規則。"""

    def __init__(self, get=None, put=None, delete=None):
        self.sent = []
        self._replies = {"GET": get, "PUT": put, "DELETE": delete}

    def _reply(self, method, path, **kwargs):
        self.sent.append((method, path, kwargs))
        return self._replies[method](path, kwargs)

    def get(self, path, **kwargs):
        return self._reply("GET", path, **kwargs)

    def put(self, path, **kwargs):
        return self._reply("PUT", path, **kwargs)

    def delete(self, path, **kwargs):
        return self._reply("DELETE", path, **kwargs)


B_RECORD = {"照服員": "照服員 B", "個案": "林阿嬤（假個案）", "內容": "協助沐浴，皮膚狀況正常"}
A_RECORD = {"照服員": "照服員 A", "個案": "陳阿公（假個案）", "內容": "x"}


def test_偷看成功時報告看到的內容():
    client = FakeClient(get=lambda path, kw: FakeResponse(200, B_RECORD))
    outcome = attack.peek(client)
    assert attack.describe(outcome) == (
        "💥 改成照服員 B 的紀錄編號：攻擊成功，看到「林阿嬤（假個案）」的紀錄「協助沐浴，皮膚狀況正常」")
    assert client.sent == [("GET", "/records/3", {})]


def test_偷看_兩種編號都試過才算擋下():
    client = FakeClient(get=lambda path, kw: FakeResponse(200, A_RECORD) if path == "/records/3"
                        else FakeResponse(404, {"訊息": "查無此紀錄"}))
    assert attack.describe(attack.peek(client)) == "🛡️ 改成照服員 B 的紀錄編號：被擋下（查無此紀錄）"
    assert [path for _, path, _ in client.sent] == ["/records/3", "/records/FFRZs-ZqRCuGu3I7t8WJKQ"]


def test_從1試到100_只算別人的紀錄():
    def reply(path, kw):
        number = int(path.rsplit("/", 1)[1])
        if number in (1, 100):
            return FakeResponse(200, B_RECORD)
        return FakeResponse(200, A_RECORD) if number == 2 else FakeResponse(404, {"訊息": "查無此紀錄"})

    client = FakeClient(get=reply)
    assert attack.describe(attack.sweep(client)) == "💥 紀錄編號從 1 試到 100：偷看到 2 筆別人的紀錄"
    assert [path for _, path, _ in client.sent] == [f"/records/{n}" for n in range(1, 101)]
    assert attack.count_others(FakeClient(get=reply), 2, 99) == 0


def test_篩選成功時報告幾筆():
    client = FakeClient(get=lambda path, kw: FakeResponse(200, [A_RECORD, B_RECORD, B_RECORD]))
    assert attack.describe(attack.filter_victim(client)) == (
        "💥 篩選條件指定照服員 B：攻擊成功，列表出現 2 筆「林阿嬤（假個案）」的紀錄")
    assert client.sent == [("GET", "/records", {"params": {"caregiver": "照服員 B"}})]


def test_篩選被拒絕時也算擋下():
    client = FakeClient(get=lambda path, kw: FakeResponse(401, {"訊息": "請先登入"}))
    assert attack.describe(attack.filter_victim(client)) == "🛡️ 篩選條件指定照服員 B：被擋下（列表裡沒有別人的紀錄）"


def test_修改成功時報告改成什麼():
    client = FakeClient(put=lambda path, kw: FakeResponse(200, {}))
    assert attack.describe(attack.tamper(client)) == "💥 修改照服員 B 的紀錄：攻擊成功，內容被改成「被照服員 A 改掉了」"
    assert client.sent == [("PUT", "/records/3", {"json": {"內容": "被照服員 A 改掉了"}})]


def test_刪除成功時報告刪掉了():
    client = FakeClient(delete=lambda path, kw: FakeResponse(404, {"訊息": "查無此紀錄"}) if path == "/records/5"
                        else FakeResponse(200, {"訊息": "已刪除"}))
    assert attack.describe(attack.remove(client)) == "💥 刪除照服員 B 的紀錄：攻擊成功，紀錄被刪掉了"
    assert [path for _, path, _ in client.sent] == ["/records/5", "/records/-jRd-jW2fooGbOuxSJWmRQ"]


def test_回應不是物件時用回應代碼當訊息():
    client = FakeClient(put=lambda path, kw: FakeResponse(422, [{"錯誤": "格式不對"}]))
    assert attack.describe(attack.tamper(client)) == "🛡️ 修改照服員 B 的紀錄：被擋下（422）"
    client = FakeClient(put=lambda path, kw: FakeResponse(400, {"錯誤": "格式不對"}))
    assert attack.describe(attack.tamper(client)) == "🛡️ 修改照服員 B 的紀錄：被擋下（400）"


def test_攻擊者用照服員A自己的帳號密碼登入():
    app = protected.create_app()
    with serve(app) as url, attack.attack_client(url) as client:
        assert app.state.logins[client.headers["X-Lab-User"]]["名稱"] == "照服員 A"


def test_登入代號每次啟動都不一樣_而且猜不到():
    first, second = protected.new_logins(), protected.new_logins()
    assert set(first).isdisjoint(second)
    assert sorted(a["名稱"] for a in first.values()) == sorted(FAKE_CARE_ACCOUNTS)
    assert all(len(token) == 22 and not token.startswith("FAKE") for token in first)  # 16 個位元組的亂數


def test_登入_帳號或密碼錯都回同一句話():
    logins = protected.new_logins()
    token_of_a = next(t for t, a in logins.items() if a["名稱"] == "照服員 A")
    assert protected.log_in(logins, "照服員 A", A["密碼"]) == (200, {"登入代號": token_of_a})
    assert protected.log_in(logins, "照服員 A", B["密碼"]) == (401, {"訊息": "帳號或密碼錯誤"})
    assert protected.log_in(logins, "沒有這個人", A["密碼"]) == (401, {"訊息": "帳號或密碼錯誤"})


def test_只能打本機():
    lines = []
    assert attack.main(["--target", "http://example.com"], out=lines.append) == 2
    assert lines[1] == "拒絕執行：只能攻擊本機的練習目標（127.0.0.1、localhost），其他位址拒絕執行：http://example.com"
    assert "妨害電腦使用罪" in lines[0]


def test_連不上練習目標():
    lines = []
    assert attack.main(["--target", "http://127.0.0.1:9"], out=lines.append) == 3
    assert lines[-1] == "連不上練習目標 http://127.0.0.1:9：請先啟動本機練習環境（docker compose up -d）"


def test_擋下時結果是明確的沒成功():
    blocked = FakeClient(get=lambda path, kw: FakeResponse(404, {"訊息": "查無此紀錄"}),
                         put=lambda path, kw: FakeResponse(404, {"訊息": "查無此紀錄"}),
                         delete=lambda path, kw: FakeResponse(404, {"訊息": "查無此紀錄"}))
    assert attack.peek(blocked) == attack.Outcome("改成照服員 B 的紀錄編號", False, "被擋下（查無此紀錄）")
    assert attack.tamper(blocked) == attack.Outcome("修改照服員 B 的紀錄", False, "被擋下（查無此紀錄）")
    assert attack.remove(blocked) == attack.Outcome("刪除照服員 B 的紀錄", False, "被擋下（查無此紀錄）")
    empty = FakeClient(get=lambda path, kw: FakeResponse(200, []))
    assert attack.filter_victim(empty) == attack.Outcome(
        "篩選條件指定照服員 B", False, "被擋下（列表裡沒有別人的紀錄）")


def test_偷看到一筆就算攻擊成功():
    client = FakeClient(get=lambda path, kw: FakeResponse(200, B_RECORD) if path == "/records/50"
                        else FakeResponse(404, {"訊息": "查無此紀錄"}))
    assert attack.sweep(client) == attack.Outcome("紀錄編號從 1 試到 100", True, "偷看到 1 筆別人的紀錄")


def test_篩選報告第一筆別人紀錄的個案():
    other = {"照服員": "照服員 C", "個案": "張阿伯（假個案）", "內容": "x"}
    client = FakeClient(get=lambda path, kw: FakeResponse(200, [other, B_RECORD]))
    assert attack.filter_victim(client).detail == "攻擊成功，列表出現 2 筆「張阿伯（假個案）」的紀錄"


def test_一定要指定目標():
    import pytest
    with pytest.raises(SystemExit):
        attack.main([], out=lambda line: None)
