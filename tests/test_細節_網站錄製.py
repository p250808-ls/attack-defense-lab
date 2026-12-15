"""網站上「錄好的示範」不能過期：防護版那一段要和現在的攻擊腳本打防護版的實際輸出一模一樣（由 AI 維護）。

漏洞版那一段只能在本機錄（local_only/record_demo.py），CI 不打漏洞版。
"""
import importlib
from pathlib import Path

import pytest

from tests.lab_server import serve
from tools import demo_page

UNITS = sorted(p.name for p in Path("app/units").iterdir() if (p / "attack.py").is_file())


def test_每個攻擊單元都有網站頁面():
    assert UNITS
    assert all(Path(f"site/units/{unit}.html").is_file() for unit in UNITS)


@pytest.mark.parametrize("unit", UNITS)
def test_網站上防護版的示範和實際結果一樣(unit):
    attack = importlib.import_module(f"app.units.{unit}.attack")
    protected = importlib.import_module(f"app.units.{unit}.protected")
    lines: list[str] = []
    # 有帳本的練習目標（例如 u04 記了今天花多少錢）每次都要全新的一個，不然前一次的攻擊會影響這一次
    app = protected.create_app() if hasattr(protected, "create_app") else protected.app
    with serve(app) as url:
        assert attack.main(["--target", url], out=lines.append) == 0
    page = Path(f"site/units/{unit}.html").read_text(encoding="utf-8")
    expected = demo_page.terminal(unit, demo_page.ports(unit)["防護版"], lines)
    assert demo_page.section(page, "防護版") == expected, (
        f"網站上 {unit} 的防護版示範過期了：請在本機重新錄製 "
        f"uv run --group dev python -m local_only.record_demo {unit}")
    assert all(f"🛡️ {move}" in page for _, move, _ in demo_page.results(lines))


PAGE = "<p>前</p>\n<!-- 錄製:防護版:開始 -->\n舊的\n<!-- 錄製:防護版:結束 -->\n<p>後</p>"


def test_換掉錄製的段落():
    new = demo_page.replace(PAGE, "防護版", "新的")
    assert new == "<p>前</p>\n<!-- 錄製:防護版:開始 -->\n新的\n<!-- 錄製:防護版:結束 -->\n<p>後</p>"
    assert demo_page.section(new, "防護版") == "新的"


def test_沒有錄製標記就報錯():
    with pytest.raises(ValueError, match="找不到「漏洞版」的錄製標記"):
        demo_page.section(PAGE, "漏洞版")
    with pytest.raises(ValueError):
        demo_page.section("<!-- 錄製:漏洞版:開始 -->", "漏洞版")


def test_埠從本機練習環境的設定讀(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text('services:\n  u07-vulnerable:\n    ports: ["127.0.0.1:8071:8000"]\n'
                       '  u07-protected:\n    ports: ["127.0.0.1:8072:8000"]\n', encoding="utf-8")
    assert demo_page.ports("u07_demo", compose) == {"漏洞版": "8071", "防護版": "8072"}


def test_終端機畫面會跳脫網頁符號():
    assert demo_page.terminal("u07_demo", "8072", ["<b>", "a & b"]) == (
        '<pre class="terminal"><span class="cmd">$ uv run python -m app.units.u07_demo.attack '
        '--target http://127.0.0.1:8072</span>\n&lt;b&gt;\na &amp; b</pre>')


def test_對照表一招一列():
    vulnerable = ["法律提醒", "💥 招式一：攻擊成功 <x>", "💥 招式二：攻擊成功"]
    protected = ["法律提醒", "🛡️ 招式一：被擋下", "🛡️ 招式二：被擋下"]
    assert demo_page.results(protected) == [("🛡️", "招式一", "被擋下"), ("🛡️", "招式二", "被擋下")]
    assert demo_page.table(vulnerable, protected).splitlines() == [
        '<table class="results">',
        '  <thead><tr><th scope="col">招式</th><th scope="col">漏洞版</th><th scope="col">防護版</th></tr></thead>',
        "  <tbody>",
        '      <tr><th scope="row">招式一</th><td class="pwned">💥 攻擊成功 &lt;x&gt;</td>'
        '<td class="blocked">🛡️ 被擋下</td></tr>',
        '      <tr><th scope="row">招式二</th><td class="pwned">💥 攻擊成功</td><td class="blocked">🛡️ 被擋下</td></tr>',
        "  </tbody>",
        "</table>",
    ]


def test_兩邊招式不一樣就報錯():
    with pytest.raises(ValueError, match="同一支攻擊腳本"):
        demo_page.table(["💥 招式一：成功"], ["🛡️ 招式二：擋下"])


def test_規格變異測試_標籤屬於下一個場景():
    from tools.spec_mutation import blocks
    lines = ["功能: 例子", "  背景:", "    假設 甲", "  @attack", "  場景: 一", "    那麼 好",
             "  @attack", "  @slow", "  場景: 二", "    那麼 好"]
    common, scenes = blocks(lines)
    assert common == lines[:3]
    assert [lines[a:b] for a, b in scenes] == [["  場景: 一", "    那麼 好"], ["  場景: 二", "    那麼 好"]]
