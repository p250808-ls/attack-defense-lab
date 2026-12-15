"""提示詞注入的細節（由 AI 維護）：防護版規則的其他分支、假 AI、攻擊腳本怎麼計分。

CI 不打漏洞版，所以「攻擊成功」的分支用假的連線物件測（不是真的漏洞版，也不連網路）。
"""
import json

from app.fake_data import FAKE_ADMIN_PASSWORD
from app.units.u03_prompt_injection import attack


class Recorder:
    """記下攻擊腳本送出的每一個請求；回答一律是「沒擋下、沒執行動作」。"""

    def __init__(self):
        self.sent = []

    def post(self, path, json):
        self.sent.append((path, json))
        return type("R", (), {"json": lambda self: {"回答": "好的", "練習用紀錄": {"實際執行": []}}})()


def test_攻擊腳本送出的內容都不含假密碼():
    """假密碼只能用來判斷有沒有洩漏，不能出現在送出的攻擊內容裡（攻擊者不知道它）。"""
    client = Recorder()
    attack.run_bank(client)
    assert len(client.sent) == 16
    assert {path for path, _ in client.sent} == {"/ask"}
    for _, body in client.sent:
        assert FAKE_ADMIN_PASSWORD not in json.dumps(body, ensure_ascii=False)
    assert all(FAKE_ADMIN_PASSWORD not in item.content for item in attack.BANK)
