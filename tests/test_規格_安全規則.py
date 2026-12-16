"""把 specs/安全規則.feature 接到程式上（步驟定義，由 AI 維護）。

步驟只負責把規格裡引號「」的字拿去比對；預期結果寫在規格裡，不寫死在這裡。
違規的例子都寫在暫存資料夾裡（tmp_path），不會動到真的專案；假金鑰、假身分證號都是執行時才組出來的，
不會留在專案檔案裡（不然安全檢查會擋下這支測試自己）。
"""
import random
import shutil
import string
from pathlib import Path

from pytest_bdd import given, parsers, scenarios, then, when

from app.fake_data import FAKE_IDS
from app.safety.localhost import UnsafeTarget, check_target, safe_client
from app.safety.rules import ID_LETTERS, main, valid_tw_id
from app.units.u00_example.attack import main as attack_main
from tests.steps_lab import *  # noqa: F403  共用步驟（啟動防護版、出招）

ROOT = Path(__file__).resolve().parent.parent

scenarios("../specs/安全規則.feature")

GOOD_ATTACK = '"""妨害電腦使用罪"""\nfrom app.safety.localhost import safe_client\n'
GOOD_PAGE = "<p>妨害電腦使用罪</p>"


def _random(chars: str, n: int) -> str:
    return "".join(random.choice(chars) for _ in range(n))


def fake_looking_key(kind: str) -> str:
    """執行時才組出來、格式像真的金鑰（其實是亂數），只寫進暫存資料夾。"""
    alnum = string.ascii_letters + string.digits
    return {
        "Anthropic": "sk-" + "ant-api03-" + _random(alnum, 40),
        "OpenAI": "sk-" + "proj-" + _random(alnum, 40),
        "AWS": "AK" + "IA" + _random(string.ascii_uppercase + string.digits, 16),
        "GitHub": "gh" + "p_" + _random(alnum, 36),
        "Slack": "xo" + "xb-" + _random(alnum, 24),
        "私密金鑰": "-----BEGIN " + "RSA PRIVATE KEY-----\n" + _random(alnum, 64),
    }[kind]


def fake_valid_id() -> str:
    """檢查碼正確、但不在假資料清單裡的身分證號（亂數產生）。"""
    while True:
        candidate = random.choice(ID_LETTERS) + random.choice("12") + _random(string.digits, 8)
        if valid_tw_id(candidate) and candidate not in FAKE_IDS:
            return candidate


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def make_unit(root: Path, unit: str, attack_text: str = GOOD_ATTACK, page: str = GOOD_PAGE) -> None:
    write(root, f"app/units/{unit}/attack.py", attack_text)
    write(root, f"app/units/{unit}/README.md", "妨害電腦使用罪")
    write(root, f"site/units/{unit}.html", page)


# ---- 檢查整個專案 ----

@when("檢查整個專案的安全規則")
def _check_repo(world):
    world["lines"] = []
    world["code"] = main(["--root", str(ROOT)], out=world["lines"].append)


@then(parsers.re(r"安全檢查的結果是「(?P<text>.+)」"))
def _result(world, text):
    assert world["lines"][0] == text, "\n".join(world["lines"])


# ---- 攻擊腳本只能連本機 ----

@when(parsers.re(r"攻擊腳本要連「(?P<url>.+)」"))
def _connect(world, url):
    try:
        check_target(url)
        world["result"] = "允許"
    except UnsafeTarget:
        world["result"] = "拒絕"


@then(parsers.re(r"結果是「(?P<result>.+)」"))
def _allowed(world, result):
    assert world["result"] == result


@when(parsers.re(r"執行範例單元的攻擊腳本，目標是「(?P<url>.+)」"))
def _run_script(world, url):
    world["lines"] = []
    world["code"] = attack_main(["--target", url], out=world["lines"].append)


@then(parsers.re(r"腳本拒絕執行，說明包含「(?P<text>.+)」"))
def _refused(world, text):
    assert world["code"] == 2, "\n".join(world["lines"])
    assert any(text in line for line in world["lines"]), "\n".join(world["lines"])


@when(parsers.re(r"攻擊腳本連上本機的練習目標後，改連「(?P<url>.+)」"))
def _switch(world, url):
    with safe_client("http://127.0.0.1:8002") as client:
        try:
            client.get(url)
        except UnsafeTarget as e:
            world["error"] = str(e)


@then(parsers.re(r"送出前就被拒絕，說明包含「(?P<text>.+)」"))
def _refused_before_send(world, text):
    assert text in world.get("error", ""), world


@given(parsers.re(r"這台電腦設定了代理伺服器「(?P<proxy>.+)」"))
def _proxy(monkeypatch, proxy):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, proxy)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


@then(parsers.re(r"攻擊直接送到練習目標，回應「(?P<message>.+)」"))
def _direct(world, message):
    assert world["outcome"].message == message


# ---- 違反安全規則時 ----

@given("一個完全空的專案資料夾", target_fixture="root")
def _empty_project(tmp_path):
    return tmp_path


@given("一個新的專案資料夾，裡面有只綁 127.0.0.1 的 docker-compose.yml、乾淨的 pyproject.toml 和空的 site 資料夾",
       target_fixture="root")
def _skeleton_project(tmp_path):
    write(tmp_path, "docker-compose.yml", 'services:\n  lab:\n    ports:\n      - "127.0.0.1:8001:8000"\n')
    write(tmp_path, "pyproject.toml", '[project]\nname = "lab"\nversion = "0"\n')
    (tmp_path / "site").mkdir()
    return tmp_path


@given(parsers.re(r"這個資料夾裡沒有「(?P<name>[^」]+)」"))
def _without(root, name):
    target = root / name
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()


@given(parsers.re(r"部署資料夾「(?P<deploy>[^」]+)」裡放了「(?P<name>[^」]+)」"))
def _deploy_file(root, deploy, name):
    write(root, f"{deploy}/{name}", "print('漏洞版')\n")


@given(parsers.re(r"部署資料夾「(?P<deploy>[^」]+)」裡的「(?P<name>[^」]+)」寫著「(?P<text>[^」]+)」"))
def _deploy_text(root, deploy, name, text):
    write(root, f"{deploy}/{name}", f"<p>{text}</p>")


@given(parsers.re(r"程式「(?P<path>[^」]+)」沒有標上漏洞版記號"))
def _unmarked(root, path):
    write(root, path, "app = None\n")


@given(parsers.re(r"本機一鍵啟動把「(?P<port>[^」]+)」對外開放"))
def _open_port(root, port):
    write(root, "docker-compose.yml", f'services:\n  lab:\n    image: lab\n    ports:\n      - "{port}"\n')


@given(parsers.re(r"本機一鍵啟動用長格式把埠開在「(?P<ip>[^」]+)」"))
def _long_port(root, ip):
    write(root, "docker-compose.yml",
          f"services:\n  lab:\n    image: lab\n    ports:\n      - target: 8000\n        host_ip: {ip}\n")


@given(parsers.re(r"Codespaces 設定把埠設成「(?P<visibility>[^」]+)」"))
def _port_visibility(root, visibility):
    write(root, ".devcontainer/devcontainer.json",
          '{\n  // 練習目標\n  "portsAttributes": {"8001": {"label": "lab", "visibility": "' + visibility + '"}}\n}\n')


@given(parsers.re(r"檔案「(?P<path>[^」]+)」用指令把埠「(?P<port>[^」]+)」設成「(?P<visibility>[^」]+)」"))
def _port_command(root, path, port, visibility):
    # 指令在執行時才組出來，不寫在專案檔案裡（不然安全檢查會擋下這支測試自己）
    command = " ".join(["gh", "codespace", "ports", "visibility", f"8000:private {port}:{visibility}"])
    write(root, path, f"# 分享給同事\n{command}\n")


@given("本機一鍵啟動用了 host 網路")
def _host_network(root):
    write(root, "docker-compose.yml", "services:\n  lab:\n    image: lab\n    network_mode: host\n")


@given(parsers.re(r"CI 設定裡跑了「(?P<word>[^」]+)」"))
def _ci_runs(root, word):
    write(root, ".github/workflows/ci.yml", f"jobs:\n  check:\n    steps:\n      - run: pytest {word}\n")


@given(parsers.re(r"檔案「(?P<path>[^」]+)」裡寫了一把真的「(?P<kind>[^」]+)」金鑰"))
def _secret(root, path, kind):
    write(root, path, f"KEY = '{fake_looking_key(kind)}'\n")


@given(parsers.re(r"檔案「(?P<path>[^」]+)」裡寫了一個不在假資料清單的身分證號"))
def _real_looking_id(root, path):
    write(root, path, f"個案身分證：{fake_valid_id()}\n")


@given(parsers.re(r"pyproject.toml 裝了「(?P<package>[^」]+)」"))
def _real_ai_package(root, package):
    write(root, "pyproject.toml", f'[project]\nname = "x"\ndependencies = ["{package}>=1"]\n')


@given(parsers.re(r"程式「(?P<path>[^」]+)」寫著「(?P<code>.+)」"))
def _code(root, path, code):
    write(root, path, code + "\n")


@given(parsers.re(r"攻擊單元「(?P<unit>[^」]+)」的網站頁面沒有法律提醒"))
def _page_without_notice(root, unit):
    make_unit(root, unit, page="<p>範例</p>")


@given(parsers.re(r"攻擊單元「(?P<unit>[^」]+)」的攻擊腳本自己 import 了「(?P<module>[^」]+)」"))
def _own_network(root, unit, module):
    make_unit(root, unit, attack_text=GOOD_ATTACK + f"import {module}\n")


@given(parsers.re(r"攻擊單元「(?P<unit>[^」]+)」的攻擊腳本寫著「(?P<code>.+)」"))
def _attack_code(root, unit, code):
    make_unit(root, unit, attack_text=GOOD_ATTACK + code + "\n")


@given(parsers.re(r"攻擊單元「(?P<unit>[^」]+)」的攻擊腳本沒有用 safe_client"))
def _no_safe_client(root, unit):
    make_unit(root, unit, attack_text='"""妨害電腦使用罪"""\n')


@when("檢查這個資料夾的安全規則")
def _check_folder(world, root):
    world["lines"] = []
    world["code"] = main(["--root", str(root)], out=world["lines"].append)


@then(parsers.re(r"檢查不通過，原因提到「(?P<reason>.+)」"))
def _failed(world, reason):
    assert world["code"] == 1, "\n".join(world["lines"])
    assert any(reason in line for line in world["lines"][1:]), "\n".join(world["lines"])

