"""單元測試：tools/attack_summary.py 的「N 種攻擊，全部擋下」算得對（由 AI 維護）。"""
from tools.attack_summary import summary


def element(first_step: str, status: str, tags=("attack",)) -> dict:
    return {"name": "場景", "tags": [{"name": t} for t in tags],
            "steps": [{"name": first_step, "result": {"status": status}},
                      {"name": "那麼", "result": {"status": "passed"}}]}


def test_全部擋下():
    text, code = summary([{"name": "單元甲", "elements": [element("招式一", "passed"), element("招式二", "passed"),
                                                         element("一般場景", "passed", tags=())]}])
    assert code == 0
    assert text.startswith("### 🛡️ 攻擊防護：2 種攻擊，全部擋下")
    assert "| 單元甲 | 招式一 | 🛡️ 擋下 |" in text


def test_有沒擋下的():
    text, code = summary([{"name": "單元甲", "elements": [element("招式一", "passed"), element("招式二", "failed")]}])
    assert code == 1
    assert text.startswith("### ❌ 攻擊防護：2 種攻擊，只擋下 1 種，**1 種沒擋下**")
    assert "| 單元甲 | 招式二 | 💥 沒擋下 |" in text


def test_一種攻擊都沒有():
    text, code = summary([{"name": "單元甲", "elements": [element("一般場景", "passed", tags=())]}])
    assert code == 1
    assert "一種攻擊都沒找到" in text
