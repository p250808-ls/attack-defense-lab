"""只在本機跑：同時啟動漏洞版和防護版，用同一支攻擊腳本兩邊都打（CI 不跑）。"""
import sys

import pytest
from pytest_bdd import parsers, scenarios, then, when

from app.fake_data import FAKE_SECRET
from app.units.u00_example import protected, vulnerable
from app.units.u00_example.attack import attack, describe
from tests.lab_server import serve

scenarios("u00_範例_前後對照.feature")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows 的命令列預設不是 UTF-8


@pytest.fixture(scope="module")
def targets():
    with serve(vulnerable.app) as vulnerable_url, serve(protected.app) as protected_url:
        yield {"漏洞版": vulnerable_url, "防護版": protected_url}


@pytest.fixture
def world():
    return {}


@when(parsers.re(r"攻擊方用「(?P<move>.+)」打開兩邊的抽屜"))
def _both(world, targets, move):
    world.update({name: attack(url, move) for name, url in targets.items()})
    print(f"\n  漏洞版 → {describe(world['漏洞版'])}\n  防護版 → {describe(world['防護版'])}")


@then(parsers.re(r"漏洞版被打穿，攻擊方看到「(?P<secret>.+)」"))
def _pwned(world, secret):
    assert world["漏洞版"].saw_secret and secret == FAKE_SECRET


@then(parsers.re(r"防護版擋下，回應「(?P<message>.+)」"))
def _blocked(world, message):
    assert world["防護版"].blocked and world["防護版"].message == message
