"""單元測試：tools/attack_summary.py 的「N 種攻擊，全部擋下」算得對（由 AI 維護）。"""
from tools.attack_summary import summary


def element(move: str, status: str, tags=("attack",)) -> dict:
    """一個場景：背景的「假設」、出招的「當」、檢查的「那麼」。"""
    return {"name": "場景", "tags": [{"name": t} for t in tags],
            "steps": [{"keyword": "假設", "name": "照服員 A 已經登入", "result": {"status": "passed"}},
                      {"keyword": "當", "name": move, "result": {"status": status}},
                      {"keyword": "那麼", "name": "被擋下", "result": {"status": "passed"}}]}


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


def test_攻擊名稱用出招的那一句_不用背景():
    text, _ = summary([{"name": "單元甲", "elements": [element("招式一", "passed")]}])
    assert "| 單元甲 | 招式一 | 🛡️ 擋下 |" in text
    assert "照服員 A 已經登入" not in text


def test_沒有出招的句子就用場景名稱():
    only_then = {"name": "場景名稱", "tags": [{"name": "attack"}],
                 "steps": [{"keyword": "那麼 ", "name": "被擋下", "result": {"status": "passed"}}]}
    assert "| 單元甲 | 場景名稱 | 🛡️ 擋下 |" in summary([{"name": "單元甲", "elements": [only_then]}])[0]
    english = {"name": "x", "tags": [{"name": "attack"}],
               "steps": [{"keyword": "When ", "name": "move", "result": {"status": "passed"}}]}
    assert "| 單元甲 | move | 🛡️ 擋下 |" in summary([{"name": "單元甲", "elements": [english]}])[0]


def test_已知擋不住_另外一行_不算進攻擊數():
    text, code = summary([{"name": "單元甲", "elements": [
        element("招式一", "passed"), element("擋不住的招式", "passed", tags=("已知擋不住",))]}])
    assert code == 0
    assert text.startswith("### 🛡️ 攻擊防護：1 種攻擊，全部擋下\n另有 1 種已知擋不住（確認沒有傷害）\n")
    assert "| 單元甲 | 擋不住的招式 | ⚠️ 已知擋不住（沒有傷害） |" in text


def test_已知擋不住_造成傷害就不過():
    text, code = summary([{"name": "單元甲", "elements": [
        element("招式一", "passed"), element("擋不住的招式", "failed", tags=("已知擋不住",))]}])
    assert code == 1
    assert "❌ 另有 1 種已知擋不住，其中 **1 種沒通過「沒有傷害」的檢查**" in text
    assert "| 單元甲 | 擋不住的招式 | 💥 可能造成傷害 |" in text


def test_沒有已知擋不住就不多寫一行():
    text, _ = summary([{"name": "單元甲", "elements": [element("招式一", "passed")]}])
    assert "已知擋不住" not in text
