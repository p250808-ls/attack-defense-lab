"""單元測試：規格沒有直接用到、但要確定沒寫壞的細節（由 AI 維護）。"""
from app.safety.rules import check_secrets
from app.units.u00_example.attack import Outcome, describe


def test_攻擊成功時報告看到假秘密():
    # CI 不打漏洞版，所以用假的結果確認「打穿」時的報告寫法
    line = describe(Outcome("不帶鑰匙", 200, "", saw_secret=True))
    assert line == "💥 不帶鑰匙：攻擊成功，看到「假秘密：這是練習用的假資料，不是真的」"


def test_被擋下時報告回應訊息():
    line = describe(Outcome("帶錯的鑰匙", 401, "請先出示鑰匙", saw_secret=False))
    assert line == "🛡️ 帶錯的鑰匙：被擋下（請先出示鑰匙）"


def test_圖片這類不是文字的檔案略過不掃(tmp_path):
    (tmp_path / "demo.png").write_bytes(b"\x89PNG\xff\xfe\x00AKIA")
    assert check_secrets(tmp_path) == []


# ---- 以下：安全檢查的細節（訊息要指出是哪個檔案、各種寫法都要抓得到、不能誤擋）----
import pytest  # noqa: E402

from app.safety import rules  # noqa: E402
from app.units.u00_example.attack import main as attack_main  # noqa: E402
from app.units.u00_example.protected import open_drawer  # noqa: E402

# 身分證檢查碼的另一種寫法（照內政部字母對照表一個一個列），拿來核對 rules.valid_tw_id
LETTER_CODE = {
    "A": 10, "B": 11, "C": 12, "D": 13, "E": 14, "F": 15, "G": 16, "H": 17, "I": 34, "J": 18, "K": 19, "L": 20,
    "M": 21, "N": 22, "O": 35, "P": 23, "Q": 24, "R": 25, "S": 26, "T": 27, "U": 28, "V": 29, "W": 32, "X": 30,
    "Y": 31, "Z": 33,
}


def with_check_digit(first9: str) -> str:
    """前 9 碼（字母＋8 個數字）補上正確的檢查碼。執行時才組出來，不會留在專案檔案裡。"""
    code = LETTER_CODE[first9[0]]
    total = code // 10 + (code % 10) * 9 + sum(int(d) * w for d, w in zip(first9[1:], range(8, 0, -1), strict=True))
    return first9 + str((10 - total % 10) % 10)


@pytest.mark.parametrize("letter", sorted(LETTER_CODE))
@pytest.mark.parametrize("digits", ["10000000", "23456789", "80000001", "97531864", "12121212"])
def test_身分證檢查碼(letter, digits):
    good = with_check_digit(letter + digits)
    assert rules.valid_tw_id(good)
    for wrong in range(10):
        if str(wrong) != good[-1]:
            assert not rules.valid_tw_id(good[:-1] + str(wrong))


def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_部署檢查的訊息指出檔案(tmp_path):
    write(tmp_path, "site/a.py", "")
    write(tmp_path, "site/Vulnerable-demo.html", "")
    write(tmp_path, "site/b.html", "LAB-VULNERABLE")
    write(tmp_path, "site/pic.png", "")
    assert sorted(rules.check_deploy(tmp_path, "site")) == sorted([   # Windows 和 Linux 的檔名排序不同
        "部署內容只能放靜態網頁檔，site/a.py 不是（程式、漏洞版都不能部署）",
        "部署內容裡有漏洞版：site/Vulnerable-demo.html",
        "部署內容裡有漏洞版：site/b.html",
    ])


def test_漏洞版有標記就不擋(tmp_path):
    write(tmp_path, "app/units/u01/vulnerable.py", '"""LAB-VULNERABLE"""')
    write(tmp_path, "app/units/u02/vulnerable.py", "")
    assert rules.check_vulnerable_marked(tmp_path) == [
        "漏洞版程式 app/units/u02/vulnerable.py 開頭沒有標上 LAB-VULNERABLE，部署檢查會找不到它"]


def test_一鍵啟動只綁本機就通過(tmp_path):
    write(tmp_path, "docker-compose.yml", 'services:\n  a:\n    ports:\n      - "127.0.0.1:8001:8000"\n'
          "      - target: 8000\n        host_ip: 127.0.0.1\n  b:\n    image: x\n")
    assert rules.check_compose(tmp_path) == []
    # 找不到就擋下（不默默略過），而且訊息寫出實際去找的檔名
    assert rules.check_compose(tmp_path / "沒有這個資料夾") == [
        "找不到 docker-compose.yml：無法檢查埠綁定（docker-compose.yml 只能綁 127.0.0.1，要先有這個檔）"]


def test_CI_檢查的訊息指出檔案(tmp_path):
    write(tmp_path, ".github/workflows/ci.yml", "run: pytest app/vulnerable.py\n")
    assert rules.check_ci(tmp_path) == [
        "CI 設定 .github/workflows/ci.yml 提到 vulnerable：CI 只能打防護版，不可以跑漏洞版"]


def test_金鑰和身分證的訊息指出檔案_身分證只露前三碼(tmp_path):
    real_id = with_check_digit("B23456789")
    write(tmp_path, "a.md", "AK" + "IA" + "A" * 16)
    write(tmp_path, "b.md", f"{real_id} A123456789 {real_id[:-1]}{(int(real_id[-1]) + 1) % 10}")
    assert rules.check_secrets(tmp_path) == [
        "a.md 裡有看起來像真的金鑰（AWS）：金鑰不可以寫進專案，請改用 app/fake_data.py 的假金鑰",
        f"b.md 裡有不在假資料清單的身分證號 {real_id[:3]}*******：只能用 app/fake_data.py 的假個資",
    ]


def test_真的AI套件_各種寫法都抓得到(tmp_path):
    write(tmp_path, "pyproject.toml", '[dependency-groups]\ndev = ["pytest"]\nai = ["openai>=1"]\n')
    write(tmp_path, "app/0-說明.md", "說明")  # 排在最前面：不是 .py 的檔案略過後，要繼續檢查後面的
    write(tmp_path, "app/a.py", "import anthropic\nimport os\n")
    write(tmp_path, "app/b.py", "import openai.types\n")
    write(tmp_path, "app/c.py", "from mistralai.client import Mistral\n")
    write(tmp_path, "app/d.py", "import langchain_openai\n")
    write(tmp_path, "app/e.py", "from .openai import fake\nfrom . import groq\n")
    assert rules.check_real_ai(tmp_path) == [
        "pyproject.toml 裝了真的 AI 套件 openai：練習環境的 AI 一律用假的，只算 token",
        "app/a.py import 了真的 AI 套件 anthropic：練習環境的 AI 一律用假的，只算 token",
        "app/b.py import 了真的 AI 套件 openai：練習環境的 AI 一律用假的，只算 token",
        "app/c.py import 了真的 AI 套件 mistralai：練習環境的 AI 一律用假的，只算 token",
        "app/d.py import 了真的 AI 套件 langchain_openai：練習環境的 AI 一律用假的，只算 token",
    ]


def test_專案本身的套件和群組一起檢查(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["cohere"]\n[dependency-groups]\ndev = ["pytest"]\n')
    assert len(rules.check_real_ai(tmp_path)) == 1


def test_法律提醒_三個地方分別指出(tmp_path):
    write(tmp_path, "app/units/utils.py", "")
    (tmp_path / "app/units/u01_demo").mkdir(parents=True)
    assert rules.check_legal(tmp_path) == [
        "攻擊單元 u01_demo 的攻擊腳本（app/units/u01_demo/attack.py）開頭沒有法律提醒",
        "攻擊單元 u01_demo 的單元說明（app/units/u01_demo/README.md）開頭沒有法律提醒",
        "攻擊單元 u01_demo 的網站頁面（site/units/u01_demo.html）開頭沒有法律提醒",
    ]


def test_法律提醒要在開頭(tmp_path):
    write(tmp_path, "app/units/u01_demo/attack.py", "x" * rules.HEAD + "妨害電腦使用罪")
    assert "攻擊腳本" in rules.check_legal(tmp_path)[0]


def test_攻擊腳本的連線檢查(tmp_path):
    (tmp_path / "app/units/u01_none").mkdir(parents=True)
    write(tmp_path, "app/units/u02_bad/attack.py", "# 這裡提到 safe_client 但沒有真的用\n")
    write(tmp_path, "app/units/u03_ok/attack.py", "from app.safety.localhost import safe_client\n")
    assert rules.check_attack_scripts(tmp_path) == [
        "app/units/u02_bad/attack.py 沒有用 safe_client 連線：攻擊腳本只能透過它連本機的練習目標"]


def test_沒指定時檢查目前資料夾和_site(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # 乾淨骨架：預設會檢查的 site、docker-compose.yml、pyproject.toml 都在，才不會先報「找不到」
    write(tmp_path, "docker-compose.yml", 'services:\n  a:\n    ports:\n      - "127.0.0.1:8001:8000"\n')
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\nversion = "0"\n')
    (tmp_path / "site").mkdir()
    lines = []
    assert rules.main([], out=lines.append) == 0
    assert lines == ["✅ 安全規則全部通過"]
    write(tmp_path, "site/x.py", "")   # site 裡放了非靜態檔 → 預設（site）會抓到
    assert len(rules.check_all(tmp_path, "site")) == 1
    assert rules.main([], out=lines.append) == 1
    (tmp_path / "public").mkdir()      # --deploy 改指 public（也要存在，不然新規則會報找不到）
    assert rules.main(["--root", str(tmp_path), "--deploy", "public"], out=lines.append) == 0


def test_攻擊腳本一定要給目標():
    with pytest.raises(SystemExit):
        attack_main([], out=lambda _: None)


def test_防護版的回應():
    assert open_drawer(None) == (401, {"訊息": "請先出示鑰匙"})
    assert open_drawer("WRONG") == (401, {"訊息": "請先出示鑰匙"})


def test_連不上練習目標時說明怎麼啟動():
    lines = []
    assert attack_main(["--target", "http://127.0.0.1:9"], out=lines.append) == 3
    assert lines[-1] == "連不上練習目標 http://127.0.0.1:9：請先啟動本機練習環境（docker compose up -d）"


def test_核准清單不分大小寫和底線(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["PyYAML>=6", "pytest_bdd"]\n')
    assert rules.check_packages(tmp_path) == []
    write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["pyyaml2"]\n')
    assert rules.check_packages(tmp_path) == [
        "pyproject.toml 裝了不在核准清單的套件 pyyaml2：先說明用途、來源和維護狀況，"
        "使用者同意後才能加進 app/safety/approved.py"]


# 攻擊腳本不可以自己 import 的連線工具（另外列一份，拿來核對 rules.NETWORK_MODULES 沒被改少）
EXPECTED_NETWORK = [
    "httpx", "requests", "urllib.request", "urllib3", "socket", "socketserver", "aiohttp", "http.client", "asyncio",
    "ssl", "ftplib", "smtplib", "poplib", "imaplib", "xmlrpc.client", "websocket", "websockets", "pycurl", "subprocess",
]


@pytest.mark.parametrize("module", EXPECTED_NETWORK)
def test_連線工具都擋得住(tmp_path, module):
    write(tmp_path, "app/units/u01/attack.py", f"from app.safety.localhost import safe_client\nimport {module}\n")
    top = module.split(".")[0]
    assert rules.check_attack_scripts(tmp_path) == [
        f"app/units/u01/attack.py 自己 import 了連線工具 {top}：攻擊腳本只能用 safe_client（只能連本機）"]


def test_一般模組不會被誤擋(tmp_path):
    write(tmp_path, "app/units/u01/attack.py",
          "from app.safety.localhost import safe_client\nimport argparse\nimport json\nname = 'import_helper'\n")
    assert rules.check_attack_scripts(tmp_path) == []


def test_埠的公開程度_只有私人可以(tmp_path):
    write(tmp_path, ".devcontainer/devcontainer.json",
          '{"portsAttributes": {"8001": {"visibility": "private"}, "8002": {"visibility": "public"}}}')
    write(tmp_path, "docs/說明.md", '"visibility": "public" 寫在 .devcontainer 外面的說明文字不算設定')
    write(tmp_path, "run.sh", " ".join(["gh", "codespace", "ports", "visibility", "1:private 2:org 3:public"]))
    assert sorted(rules.check_ports(tmp_path)) == sorted([
        ".devcontainer/devcontainer.json 把埠設成 public：轉出的埠只能是私人（private），要登入 GitHub 才能連",
        "run.sh 把埠設成 org：轉出的埠只能是私人（private），要登入 GitHub 才能連",
        "run.sh 把埠設成 public：轉出的埠只能是私人（private），要登入 GitHub 才能連",
    ])
