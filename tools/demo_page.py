"""網站「錄好的示範」：把攻擊腳本的實際輸出放進單元頁面（每個單元共用）。

單元頁面裡用一對註解標出要放錄製結果的地方：
    <!-- 錄製:漏洞版:開始 --> … <!-- 錄製:漏洞版:結束 -->
    <!-- 錄製:防護版:開始 --> … <!-- 錄製:防護版:結束 -->
    <!-- 錄製:對照表:開始 --> … <!-- 錄製:對照表:結束 -->
錄製（會啟動漏洞版）只在自己電腦上跑：local_only/record_demo.py。
CI 只用這裡的函式讀出「防護版」那一段，和防護版現在的實際輸出比對，確保網站上的示範沒有過期。
"""
import html
import re
from pathlib import Path

import yaml

SIDES = ("漏洞版", "防護版")
_RESULT = re.compile(r"^(?P<mark>💥|🛡️) (?P<move>[^：]+)：(?P<detail>.+)$")


def _markers(name: str) -> tuple[str, str]:
    return f"<!-- 錄製:{name}:開始 -->", f"<!-- 錄製:{name}:結束 -->"


def section(page: str, name: str) -> str:
    """頁面裡某一段錄製結果（不含標記）。"""
    start, end = _markers(name)
    if start not in page or end not in page:
        raise ValueError(f"頁面裡找不到「{name}」的錄製標記")
    return page.split(start, 1)[1].split(end, 1)[0].strip()


def replace(page: str, name: str, content: str) -> str:
    """把某一段錄製結果換成 content（標記本身和頁面其他地方都不動）。"""
    section(page, name)
    start, end = _markers(name)
    before, rest = page.split(start, 1)
    after = rest.split(end, 1)[1]
    return f"{before}{start}\n{content}\n{end}{after}"


def ports(unit: str, compose: Path = Path("docker-compose.yml")) -> dict[str, str]:
    """{漏洞版: 主機埠, 防護版: 主機埠}，從 docker-compose.yml 讀（服務名稱是 uNN-vulnerable、uNN-protected）。"""
    services = yaml.safe_load(compose.read_text(encoding="utf-8"))["services"]
    prefix = unit.split("_")[0]
    return {side: services[f"{prefix}-{kind}"]["ports"][0].split(":")[1]
            for side, kind in zip(SIDES, ("vulnerable", "protected"), strict=True)}


def terminal(unit: str, port: str, lines: list[str]) -> str:
    """一段終端機畫面：指令 + 攻擊腳本的輸出。"""
    command = f"$ uv run python -m app.units.{unit}.attack --target http://127.0.0.1:{port}"
    body = "\n".join(html.escape(line) for line in lines)
    return f'<pre class="terminal"><span class="cmd">{html.escape(command)}</span>\n{body}</pre>'


def results(lines: list[str]) -> list[tuple[str, str, str]]:
    """攻擊腳本輸出裡每一招的（符號, 招式, 結果）。"""
    return [(m["mark"], m["move"], m["detail"]) for m in map(_RESULT.match, lines) if m]


def table(vulnerable: list[str], protected: list[str]) -> str:
    """每一招一列：漏洞版和防護版的結果並排。兩邊的招式必須一樣（同一支腳本）。"""
    left, right = results(vulnerable), results(protected)
    if [r[1] for r in left] != [r[1] for r in right]:
        raise ValueError("漏洞版和防護版的招式不一樣：要用同一支攻擊腳本")
    rows = [f"      <tr><th scope=\"row\">{html.escape(v[1])}</th>"
            f"<td class=\"pwned\">{v[0]} {html.escape(v[2])}</td>"
            f"<td class=\"blocked\">{p[0]} {html.escape(p[2])}</td></tr>" for v, p in zip(left, right, strict=True)]
    return "\n".join([
        '<table class="results">',
        '  <thead><tr><th scope="col">招式</th><th scope="col">漏洞版</th><th scope="col">防護版</th></tr></thead>',
        "  <tbody>", *rows, "  </tbody>", "</table>"])
