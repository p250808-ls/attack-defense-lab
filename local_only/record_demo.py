"""只在本機跑：錄下「同一支攻擊腳本打漏洞版、打防護版」的實際輸出，放進網站的單元頁面（CI 不跑）。

用法：uv run --group dev python -m local_only.record_demo u01_idor
會在本機（127.0.0.1）同時啟動漏洞版和防護版，跑完就關掉；頁面上顯示的指令用 docker-compose.yml 裡的埠。
"""
import importlib
import sys
from pathlib import Path

from tests.lab_server import serve
from tools import demo_page


def run_attack(attack_module, url: str) -> list[str]:
    lines: list[str] = []
    code = attack_module.main(["--target", url], out=lines.append)
    assert code == 0, "\n".join(lines)
    return lines


def record(unit: str, root: Path = Path(".")) -> Path:
    load = lambda name: importlib.import_module(f"app.units.{unit}.{name}")  # noqa: E731
    attack = load("attack")
    with serve(load("vulnerable").app) as vulnerable_url, serve(load("protected").app) as protected_url:
        lines = {"漏洞版": run_attack(attack, vulnerable_url), "防護版": run_attack(attack, protected_url)}
    page_path = root / "site" / "units" / f"{unit}.html"
    page = page_path.read_text(encoding="utf-8")
    shown_ports = demo_page.ports(unit, root / "docker-compose.yml")
    for side in demo_page.SIDES:
        page = demo_page.replace(page, side, demo_page.terminal(unit, shown_ports[side], lines[side]))
    page = demo_page.replace(page, "對照表", demo_page.table(lines["漏洞版"], lines["防護版"]))
    page_path.write_text(page, encoding="utf-8")
    return page_path


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(f"已更新 {record(sys.argv[1])}")
