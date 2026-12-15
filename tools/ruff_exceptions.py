"""資安規則例外的報表：列出目前有幾處「跳過 ruff 資安規則（S 開頭）」，各在哪裡、理由是什麼（關卡的一部分）。

用法：python tools/ruff_exceptions.py [--root .] [--base 比較的版本]

算法：程式裡每一行單行例外（noqa 後面接 S 開頭的規則代號）算 1 處；
pyproject.toml 的 per-file-ignores 裡，每一個含 S 規則的檔案樣式算 1 處（整個檔案或資料夾都不檢查，特別標出來）。
有給 --base 時，和那個版本比，寫出多了或少了幾處。
沒寫理由的例外不能合併（回 1）；數量變多只標出來，由使用者決定。
"""
import argparse
import io
import re
import sys
import tokenize
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report import _git  # noqa: E402  沿用報表的 git 小工具（不另外執行外部程式，避免多一處資安規則例外）

SKIP_DIRS = {".git", ".venv", "mutants", "spec-mutants", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"}
NOQA = re.compile(r"#\s*noqa:\s*([A-Z]+[0-9]+(?:\s*,\s*[A-Z]+[0-9]+)*)\s*(.*)$")
TABLE = "[tool.ruff.lint.per-file-ignores]"
ENTRY = re.compile(r'^\s*"(?P<pattern>[^"]+)"\s*=\s*\[(?P<codes>[^\]]*)\]\s*(?:#\s*(?P<reason>.*))?$')


def inline(path: str, source: str) -> list[dict]:
    """一個 .py 檔裡的單行例外（只看真正的註解，不看字串）。"""
    found = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, SyntaxError):
        return found
    for token in tokens:
        if token.type != tokenize.COMMENT:
            continue
        m = NOQA.search(token.string)
        codes = [c.strip() for c in m[1].split(",")] if m else []
        security = [c for c in codes if c.startswith("S")]
        if security:
            found.append({"where": f"{path} 第 {token.start[0]} 行", "codes": security, "reason": m[2].strip()})
    return found


def per_file(pyproject: str) -> list[dict]:
    """pyproject.toml 裡整個檔案或資料夾的例外。"""
    found, inside = [], False
    for line in pyproject.splitlines():
        if line.strip().startswith("["):
            inside = line.strip() == TABLE
            continue
        m = ENTRY.match(line) if inside else None
        codes = re.findall(r'"([A-Z]+[0-9]*)"', m["codes"]) if m else []
        security = [c for c in codes if c.startswith("S")]
        if security:
            found.append({"where": f"{m['pattern']}（整個檔案都不檢查）", "codes": security,
                          "reason": (m["reason"] or "").strip()})
    return found


def collect(files: dict[str, str]) -> list[dict]:
    """files：{路徑: 內容}。"""
    found = per_file(files.get("pyproject.toml", ""))
    for path in sorted(files):
        if path.endswith(".py"):
            found += inline(path, files[path])
    return found


def working_tree(root: Path) -> dict[str, str]:
    files = {}
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        wanted = path.suffix == ".py" or rel.as_posix() == "pyproject.toml"
        if wanted and path.is_file() and not SKIP_DIRS.intersection(rel.parts):
            files[rel.as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    return files


def at_version(root: Path, base: str) -> dict[str, str] | None:
    names = _git(str(root), "ls-tree", "-r", "--name-only", base)
    if names is None:
        return None
    wanted = [n for n in names.splitlines() if n.endswith(".py") or n == "pyproject.toml"]
    return {n: _git(str(root), "show", f"{base}:{n}") or "" for n in wanted}


def report(found: list[dict], before: list[dict] | None) -> tuple[str, int]:
    whole = sum("整個檔案" in f["where"] for f in found)
    lines = [f"### 資安規則例外：目前 {len(found)} 處",
             f"整個檔案或資料夾不檢查 {whole} 處、單行例外 {len(found) - whole} 處。"]
    if before is not None:
        diff = len(found) - len(before)
        if diff > 0:
            lines.append(f"⚠️ **比上一版多 {diff} 處**，請確認每一處都是你同意的。")
        else:
            lines.append("和上一版一樣。" if diff == 0 else f"比上一版少 {-diff} 處。")
    missing = [f for f in found if not f["reason"]]
    if missing:
        lines.append(f"❌ **有 {len(missing)} 處沒寫理由，不能合併**：每一處例外都要寫為什麼可以跳過。")
    lines += ["", "| 位置 | 跳過的規則 | 理由 |", "|---|---|---|"]
    lines += [f"| {f['where']} | {'、'.join(f['codes'])} | {f['reason'] or '❌ 沒寫理由'} |" for f in found]
    return "\n".join(lines) + "\n", 1 if missing else 0


def main(argv: list[str] | None = None, out=print) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--base")
    args = ap.parse_args(argv)
    root = Path(args.root)
    before_files = at_version(root, args.base) if args.base else None
    text, code = report(collect(working_tree(root)), collect(before_files) if before_files is not None else None)
    out(text)
    return code


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
