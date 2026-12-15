"""單元測試：tools/ruff_exceptions.py 的「資安規則例外：目前 N 處」算得對（由 AI 維護）。"""
from tools.report import _git
from tools.ruff_exceptions import collect, main, report

PYPROJECT = '''[tool.ruff.lint.per-file-ignores]
"tests/**" = ["S101"]   # 測試用 assert
"x.py" = ["E501"]       # 不是資安規則，不算
"y.py" = ["S"]
[tool.other]
"z.py" = ["S101"]
'''


def test_整個檔案和單行例外都算():
    found = collect({
        "pyproject.toml": PYPROJECT,
        "a.py": 'x = 1  # noqa: S105  假的\ny = "# noqa: S101 寫在字串裡不算"\nz = 2  # noqa: E501\n',
        "b.py": "import os  # noqa: F401, S404\n",
        "c.txt": "# noqa: S101",
        "broken.py": "def (",
    })
    assert found == [
        {"where": "tests/**（整個檔案都不檢查）", "codes": ["S101"], "reason": "測試用 assert"},
        {"where": "y.py（整個檔案都不檢查）", "codes": ["S"], "reason": ""},
        {"where": "a.py 第 1 行", "codes": ["S105"], "reason": "假的"},
        {"where": "b.py 第 1 行", "codes": ["S404"], "reason": ""},
    ]


def test_報表寫出數量和理由():
    found = [{"where": "a.py 第 1 行", "codes": ["S105"], "reason": "假的"},
             {"where": "tests/**（整個檔案都不檢查）", "codes": ["S101", "S311"], "reason": "測試"}]
    text, code = report(found, before=found[:1])
    assert code == 0
    assert text.splitlines()[:3] == ["### 資安規則例外：目前 2 處", "整個檔案或資料夾不檢查 1 處、單行例外 1 處。",
                                     "⚠️ **比上一版多 1 處**，請確認每一處都是你同意的。"]
    assert "| tests/**（整個檔案都不檢查） | S101、S311 | 測試 |" in text
    assert report(found, before=found)[0].splitlines()[2] == "和上一版一樣。"
    assert report(found[:1], before=found)[0].splitlines()[2] == "比上一版少 1 處。"
    assert report(found, before=None)[0].splitlines()[2] == ""  # 沒有上一版就不比較


def test_沒寫理由就不能合併():
    text, code = report([{"where": "a.py 第 1 行", "codes": ["S105"], "reason": ""}], before=None)
    assert code == 1
    assert "❌ **有 1 處沒寫理由，不能合併**" in text
    assert "| a.py 第 1 行 | S105 | ❌ 沒寫理由 |" in text


def test_和上一版比較(tmp_path):
    def git(*args):
        assert _git(str(tmp_path), *args) is not None

    git("init", "-q")
    (tmp_path / "a.py").write_text("x = 1  # noqa: S105  假的\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("說明", encoding="utf-8")
    git("add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "base")
    (tmp_path / "b.py").write_text("y = 2  # noqa: S105  也是假的\n", encoding="utf-8")
    lines = []
    assert main(["--root", str(tmp_path), "--base", "HEAD"], out=lines.append) == 0
    assert "⚠️ **比上一版多 1 處**" in lines[0]
    lines.clear()
    main(["--root", str(tmp_path), "--base", "沒有這個版本"], out=lines.append)
    assert "上一版" not in lines[0]
