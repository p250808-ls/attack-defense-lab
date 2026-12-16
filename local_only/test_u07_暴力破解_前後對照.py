"""只在本機跑：同時啟動／建立漏洞版和防護版，用同一支攻擊腳本兩邊都打（CI 不跑）。
示範兩件事：硬猜密碼（漏洞版猜中、防護版被鎖），以及冒充督導解鎖（漏洞版成功、防護版被擋）。"""
import sys

import pytest
from pytest_bdd import parsers, scenarios, then, when
from starlette.testclient import TestClient

from app.units.u07_brute_force import attack, protected, vulnerable
from tests.lab_server import serve

scenarios("u07_暴力破解_前後對照.feature")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows 的命令列預設不是 UTF-8


@pytest.fixture
def world():
    return {}


@when("攻擊者用硬猜密碼的攻擊腳本打漏洞版和防護版")
def _both(world):
    with serve(vulnerable.app) as vulnerable_url, serve(protected.create_app()) as protected_url:
        for name, url in (("漏洞版", vulnerable_url), ("防護版", protected_url)):
            world[name] = []
            assert attack.main(["--target", url], out=world[name].append) == 0
    print("\n" + "\n".join(f"  {a}\n  {b}" for a, b in zip(world["漏洞版"][1:], world["防護版"][1:], strict=True)))


@when(parsers.re(r"一個沒登入的人只在內容裡自稱「(?P<sup>[^」]+)」，"
                 r"對漏洞版和防護版各送一次解鎖「(?P<target>[^」]+)」的請求"))
def _impersonate(world, sup, target):
    body = {"督導": sup, "帳號": target}  # 沒帶登入代號，只在內容裡自稱督導
    world["漏洞版解鎖"] = TestClient(vulnerable.app).post("/unlock", json=body)
    world["防護版解鎖"] = TestClient(protected.create_app()).post("/unlock", json=body)


@then(parsers.re(r"漏洞版的報告有「(?P<line>.+)」"))
def _pwned(world, line):
    assert line in world["漏洞版"], "\n".join(world["漏洞版"])


@then(parsers.re(r"防護版的報告有「(?P<line>.+)」"))
def _blocked(world, line):
    assert line in world["防護版"], "\n".join(world["防護版"])


@then(parsers.re(r"漏洞版的解鎖回應代碼是「(?P<code>\d+)」（冒充成功）"))
def _vuln_unlock(world, code):
    assert world["漏洞版解鎖"].status_code == int(code)


@then(parsers.re(r"防護版的解鎖回應代碼是「(?P<code>\d+)」，內容是「(?P<msg>[^」]+)」（被擋下）"))
def _prot_unlock(world, code, msg):
    assert world["防護版解鎖"].status_code == int(code)
    assert world["防護版解鎖"].json() == {"訊息": msg}
