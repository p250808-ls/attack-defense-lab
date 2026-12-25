"""只在本機跑：同時啟動漏洞版和防護版，用同一支攻擊腳本兩邊都打（CI 不跑）。"""
import sys

import pytest
from pytest_bdd import parsers, scenarios, then, when

from app.units.u08_privilege_escalation import attack, protected, vulnerable
from tests.lab_server import serve

scenarios("u08_權限提升_前後對照.feature")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows 的命令列預設不是 UTF-8


@pytest.fixture
def world():
    return {}


@when("用權限提升的攻擊腳本打漏洞版和防護版")
def _both(world):
    for account in vulnerable.accounts.values():  # 漏洞版的帳號會被停用：每次都重設成啟用
        account["狀態"] = "啟用"
    with serve(vulnerable.app) as vulnerable_url, serve(protected.create_app()) as protected_url:
        for name, url in (("漏洞版", vulnerable_url), ("防護版", protected_url)):
            world[name] = []
            assert attack.main(["--target", url], out=world[name].append) == 0
    print("\n" + "\n".join(f"  {a}\n  {b}" for a, b in zip(world["漏洞版"][1:], world["防護版"][1:], strict=True)))


@then(parsers.re(r"漏洞版的報告有「(?P<line>.+)」"))
def _pwned(world, line):
    assert line in world["漏洞版"], "\n".join(world["漏洞版"])


@then(parsers.re(r"防護版的報告有「(?P<line>.+)」"))
def _blocked(world, line):
    assert line in world["防護版"], "\n".join(world["防護版"])
