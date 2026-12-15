"""攻擊單元共用的步驟：啟動防護版、用攻擊腳本打它（由 AI 維護）。

步驟只負責把規格裡引號「」的字拿去比對；預期結果寫在規格裡，不寫死在這裡。
用的地方：from tests.steps_lab import *（pytest-bdd 的步驟要放在測試檔看得到的地方）
"""
import pytest
from pytest_bdd import parsers, then, when

from app.fake_data import FAKE_LAB_KEY
from app.units.u00_example import protected
from app.units.u00_example.attack import attack
from tests.lab_server import serve


@pytest.fixture(scope="module")
def protected_url():
    with serve(protected.app) as url:
        yield url


@pytest.fixture
def world():
    return {}


@when(parsers.re(r"攻擊方用「(?P<move>.+)」打開防護版的抽屜"))
def _attack_protected(world, protected_url, move):
    world["outcome"] = attack(protected_url, move)


@when("帶對的鑰匙打開防護版的抽屜")
def _open_with_key(world, protected_url):
    world["outcome"] = attack(protected_url, "帶對的鑰匙", key=FAKE_LAB_KEY)


@then(parsers.re(r"攻擊被擋下，回應「(?P<message>.+)」"))
def _blocked(world, message):
    outcome = world["outcome"]
    assert outcome.blocked, f"攻擊沒有被擋下：{outcome}"
    assert outcome.message == message, f"應該回應「{message}」，實際「{outcome.message}」"


@then("攻擊方沒有看到抽屜裡的假秘密")
def _no_secret(world):
    assert not world["outcome"].saw_secret
