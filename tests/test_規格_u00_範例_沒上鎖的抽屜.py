"""把 specs/u00_範例_沒上鎖的抽屜.feature 接到程式上（步驟定義，由 AI 維護）。CI 只打防護版。"""
from pytest_bdd import parsers, scenarios, then, when

from app.fake_data import FAKE_SECRET
from app.units.u00_example.attack import main
from tests.steps_lab import *  # noqa: F403  共用步驟（啟動防護版、出招、擋下）

scenarios("../specs/u00_範例_沒上鎖的抽屜.feature")


@then(parsers.re(r"看到「(?P<secret>.+)」"))
def _saw(world, secret):
    outcome = world["outcome"]
    assert outcome.status == 200, f"帶對鑰匙卻打不開：{outcome}"
    assert outcome.saw_secret, f"沒有看到抽屜裡的東西：{outcome}"
    assert FAKE_SECRET == secret


@when("執行範例單元的攻擊腳本，目標是防護版")
def _run_script(world, protected_url):
    world["lines"] = []
    world["code"] = main(["--target", protected_url], out=world["lines"].append)


@then(parsers.re(r"腳本報告「(?P<line>.+)」"))
def _reported(world, line):
    assert world["code"] == 0
    assert line in world["lines"], "\n".join(world["lines"])
