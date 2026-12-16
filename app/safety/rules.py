"""安全規則的自動檢查：每次 CI 都跑，也接在 specs/安全規則.feature 上。

用法：uv run python -m app.safety.rules [--root 專案資料夾] [--deploy site]
全部通過回 0；有問題就一條一條用中文列出來，回 1。

檢查的規則（對應 CLAUDE.md 的「安全規則」）：
1. 部署內容（公開網站）只能有靜態網頁檔，不能有漏洞版
2. 每個漏洞版程式都要標上 LAB-VULNERABLE，部署檢查才找得到它
3. 本機一鍵啟動（docker-compose.yml）只能綁 127.0.0.1，不能對外開放
4. CI 不可以跑漏洞版（local_only/ 的對照示範、漏洞版程式）
5. 不可以有真的金鑰，或不在假資料清單裡的身分證號
6. 不可以接真的 AI（不裝、不 import 真的 AI 套件，不寫真的 AI 網址）
7. 每個攻擊單元開頭都有法律提醒（攻擊腳本、單元說明、網站頁面）
8. 攻擊腳本只能用 safe_client 連線（只能連本機），不可以自己 import 連線工具
10. Codespaces 轉出的埠只能是私人：設定或指令裡出現 public、org 就擋下
    （Codespaces 沒辦法在設定檔裡把埠「鎖」成私人，預設是私人；這條檢查確保專案裡沒有任何地方把它改掉）
9. 只能裝核准過的套件（app/safety/approved.py），不可以隨便引入
   （危險的寫法由 ruff 的資安規則檢查；套件的已知漏洞由 CI 的 pip-audit 掃描）
"""
import argparse
import ast
import operator
import re
import sys
import tomllib
from pathlib import Path

import yaml

from app.fake_data import FAKE_IDS
from app.legal import LEGAL_KEYWORD
from app.safety.approved import APPROVED

VULNERABLE_MARK = "LAB-VULNERABLE"
STATIC_SUFFIXES = frozenset({
    ".html", ".css", ".js", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".json", ".txt", ".md",
    ".mp4", ".webm", ".vtt", ".woff2",
})
SKIP_DIRS = frozenset({
    ".git", ".venv", "mutants", "spec-mutants", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache",
})
SECRET_PATTERNS = {
    "Anthropic": r"sk-ant-[A-Za-z0-9_\-]{20,}",
    "OpenAI": r"sk-(?:proj-)?[A-Za-z0-9]{20,}",
    "AWS": r"AKIA[0-9A-Z]{16}",
    "GitHub": r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})",
    "Slack": r"xox[abprs]-[A-Za-z0-9\-]{10,}",
    "私密金鑰": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}
TW_ID = re.compile(r"(?<![A-Za-z0-9])([A-Z][1289]\d{8})(?![0-9])")
ID_LETTERS = "ABCDEFGHJKLMNPQRSTUVXYWZIO"  # A=10、B=11 …… 照內政部的對照順序
ID_CODES = {letter: code for code, letter in enumerate(ID_LETTERS, start=10)}
REAL_AI_PACKAGES = frozenset({
    "anthropic", "openai", "google-generativeai", "google-genai", "litellm", "cohere", "mistralai", "langchain",
    "langchain-openai", "langchain-anthropic", "groq",
})
REAL_AI_HOSTS = ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com")
# 攻擊腳本不可以自己 import 的模組：凡是能連網路（或叫別的程式去連）的都算
NETWORK_MODULES = frozenset({
    "httpx", "requests", "urllib", "urllib3", "socket", "socketserver", "aiohttp", "http", "asyncio", "ssl",
    "ftplib", "smtplib", "poplib", "imaplib", "xmlrpc", "websocket", "websockets", "pycurl", "subprocess",
})
DYNAMIC_IMPORT = "__import__"
# Codespaces 埠的公開程度：設定檔裡的 "visibility"，或 gh 指令的 ports visibility（埠號:公開程度）
PORT_VISIBILITY_SETTING = re.compile(r'"visibility"\s*:\s*"(?P<value>[^"]*)"')
PORT_VISIBILITY_COMMAND = re.compile(r"gh\s+codespace\s+ports\s+visibility\b(?P<args>[^\n]*)")
PORT_NOT_PRIVATE = re.compile(r":\s*(public|org)\b")
HEAD = 2000  # 「開頭」：法律提醒要出現在檔案的前 2000 個字裡


def _files(folder: Path):
    for path in sorted(folder.rglob("*")):
        if path.is_file() and not SKIP_DIRS.intersection(path.relative_to(folder).parts):
            yield path


def _text(path: Path) -> str:
    """檔案的文字；不是文字檔（圖片）或不存在就當成空的。"""
    try:
        return path.read_text(encoding="utf-8")  # pragma: no mutate（utf-8 和 UTF-8 一樣）
    except (UnicodeDecodeError, OSError):
        return ""  # pragma: no mutate（這裡回什麼字都不會被當成違規，效果一樣）


def check_deploy(root: Path, deploy: str) -> list[str]:
    """1. 部署內容只能有靜態網頁檔，不能有漏洞版。"""
    folder = root / deploy
    if not folder.is_dir():
        return [f"找不到部署資料夾 {deploy}：公開網站（{deploy}）只放靜態網頁檔，要先有這個資料夾才檢查得了"]
    problems = []
    for path in _files(folder):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() not in STATIC_SUFFIXES:
            problems.append(f"部署內容只能放靜態網頁檔，{rel} 不是（程式、漏洞版都不能部署）")
        elif "vulnerable" in path.name.lower() or VULNERABLE_MARK in _text(path):
            problems.append(f"部署內容裡有漏洞版：{rel}")
    return problems


def check_vulnerable_marked(root: Path) -> list[str]:
    """2. 每個漏洞版程式都要標上 LAB-VULNERABLE。"""
    return [f"漏洞版程式 {p.relative_to(root).as_posix()} 開頭沒有標上 {VULNERABLE_MARK}，部署檢查會找不到它"
            for p in _files(root / "app") if p.name == "vulnerable.py" and VULNERABLE_MARK not in _text(p)]


def check_compose(root: Path) -> list[str]:
    """3. docker-compose.yml 只能綁 127.0.0.1。"""
    path = root / "docker-compose.yml"
    if not path.exists():
        return [f"找不到 {path.name}：無法檢查埠綁定（{path.name} 只能綁 127.0.0.1，要先有這個檔）"]
    problems = []
    services = (yaml.safe_load(_text(path)) or {}).get("services") or {}
    for name, service in services.items():
        if service.get("network_mode") == "host":
            problems.append(f"docker-compose.yml 的 {name} 不可以用 host 網路，只能綁 127.0.0.1")
        for port in service.get("ports") or []:
            local = port.get("host_ip") == "127.0.0.1" if isinstance(port, dict) else str(port).startswith("127.0.0.1:")
            if not local:
                problems.append(f"docker-compose.yml 的 {name} 只能綁 127.0.0.1，不能對外開放：{port}")
    return problems


def check_ci(root: Path) -> list[str]:
    """4. CI 不可以跑漏洞版。"""
    problems = []
    for path in _files(root / ".github"):
        text = _text(path)
        for word in ("local_only", "vulnerable"):
            if word in text:
                rel = path.relative_to(root).as_posix()
                problems.append(f"CI 設定 {rel} 提到 {word}：CI 只能打防護版，不可以跑漏洞版")
    return problems


def valid_tw_id(value: str) -> bool:
    """身分證號（含新式居留證）的檢查碼對不對。"""
    n = ID_CODES[value[0]]
    digits = [n // 10, n % 10, *map(int, value[1:])]
    weights = [1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1]
    return sum(map(operator.mul, digits, weights)) % 10 == 0


def check_secrets(root: Path) -> list[str]:
    """5. 不可以有真的金鑰，或不在假資料清單裡的身分證號。"""
    problems = []
    for path in _files(root):
        text = _text(path)
        rel = path.relative_to(root).as_posix()
        for label, pattern in SECRET_PATTERNS.items():
            if re.search(pattern, text):
                problems.append(f"{rel} 裡有看起來像真的金鑰（{label}）："
                                "金鑰不可以寫進專案，請改用 app/fake_data.py 的假金鑰")
        for found in TW_ID.findall(text):
            if found not in FAKE_IDS and valid_tw_id(found):
                problems.append(f"{rel} 裡有不在假資料清單的身分證號 {found[:3]}*******："
                                "只能用 app/fake_data.py 的假個資")
    return problems


def _pyproject(root: Path) -> Path:
    return root / "pyproject.toml"


def _packages(root: Path) -> list[str]:
    """pyproject.toml 裡直接裝的套件名稱（專案本身和每個 dependency-groups）。"""
    pyproject = _pyproject(root)
    if not pyproject.exists():
        return []
    data = tomllib.loads(_text(pyproject))
    deps = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("dependency-groups", {}).values():
        deps += [d for d in group if isinstance(d, str)]
    return [re.split(r"[\s<>=!~;\[]", dep)[0].lower().replace("_", "-") for dep in deps]


def check_real_ai(root: Path) -> list[str]:
    """6. 不可以接真的 AI。"""
    problems = []
    for name in _packages(root):
        if name in REAL_AI_PACKAGES:
            problems.append(f"pyproject.toml 裝了真的 AI 套件 {name}：練習環境的 AI 一律用假的，只算 token")
    for path in _files(root / "app"):
        if path.suffix != ".py":
            continue
        text = _text(path)
        rel = path.relative_to(root).as_posix()
        for module in _imports(text):
            if module.replace("_", "-") in REAL_AI_PACKAGES:
                problems.append(f"{rel} import 了真的 AI 套件 {module}：練習環境的 AI 一律用假的，只算 token")
        for host in REAL_AI_HOSTS:
            if host in text and path.parent.name != "safety":  # 安全檢查自己要列出這些網址，不算
                problems.append(f"{rel} 寫了真的 AI 網址 {host}：練習環境的 AI 一律用假的，只算 token")
    return problems


def _imports(source: str) -> set[str]:
    modules = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            modules.add(node.module.split(".")[0])
    return modules


def _units(root: Path) -> list[Path]:
    units = root / "app" / "units"
    return sorted(p for p in units.iterdir() if p.is_dir() and p.name.startswith("u")) if units.exists() else []


def check_legal(root: Path) -> list[str]:
    """7. 每個攻擊單元開頭都有法律提醒。"""
    problems = []
    for unit in _units(root):
        places = {
            "攻擊腳本": unit / "attack.py",
            "單元說明": unit / "README.md",
            "網站頁面": root / "site" / "units" / f"{unit.name}.html",
        }
        for label, path in places.items():
            if LEGAL_KEYWORD not in _text(path)[:HEAD]:
                rel = path.relative_to(root).as_posix()
                problems.append(f"攻擊單元 {unit.name} 的{label}（{rel}）開頭沒有法律提醒")
    return problems


def check_attack_scripts(root: Path) -> list[str]:
    """8. 攻擊腳本只能用 safe_client 連線。"""
    problems = []
    for unit in _units(root):
        path = unit / "attack.py"
        if not path.exists():
            continue
        text = _text(path)
        rel = path.relative_to(root).as_posix()
        if "from app.safety.localhost import" not in text or "safe_client" not in text:
            problems.append(f"{rel} 沒有用 safe_client 連線：攻擊腳本只能透過它連本機的練習目標")
        modules = _imports(text)
        for module in sorted(modules & NETWORK_MODULES):
            problems.append(f"{rel} 自己 import 了連線工具 {module}：攻擊腳本只能用 safe_client（只能連本機）")
        if "importlib" in modules:
            problems.append(f"{rel} 不可以動態載入模組（importlib）：會繞過「不可以自己 import 連線工具」的檢查")
        if _uses_dynamic_import(text):
            problems.append(f"{rel} 不可以動態載入模組（__import__）：會繞過「不可以自己 import 連線工具」的檢查")
    return problems


def _uses_dynamic_import(source: str) -> bool:
    """有沒有用到 __import__（直接呼叫，或寫成字串再用 getattr 拿出來）。"""
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name) and node.id == DYNAMIC_IMPORT:
            return True
        if isinstance(node, ast.Constant) and node.value == DYNAMIC_IMPORT:
            return True
    return False


def check_packages(root: Path) -> list[str]:
    """9. 只能裝核准過的套件。"""
    pyproject = _pyproject(root)
    if not pyproject.exists():
        return [f"找不到 {pyproject.name}：無法檢查套件清單（只能裝 app/safety/approved.py 核准過的套件）"]
    return [f"pyproject.toml 裝了不在核准清單的套件 {name}：先說明用途、來源和維護狀況，"
            "使用者同意後才能加進 app/safety/approved.py"
            for name in _packages(root) if name not in APPROVED]


def check_ports(root: Path) -> list[str]:
    """10. Codespaces 轉出的埠只能是私人。"""
    problems = []
    for path in _files(root):
        text = _text(path)
        rel = path.relative_to(root).as_posix()
        in_devcontainer = path.relative_to(root).parts[0] == ".devcontainer"
        settings = PORT_VISIBILITY_SETTING.finditer(text) if in_devcontainer else []
        bad = [m["value"] for m in settings if m["value"] != "private"]
        bad += [m[1] for c in PORT_VISIBILITY_COMMAND.finditer(text) for m in PORT_NOT_PRIVATE.finditer(c["args"])]
        problems += [f"{rel} 把埠設成 {value}：轉出的埠只能是私人（private），要登入 GitHub 才能連" for value in bad]
    return problems


def check_all(root: Path, deploy: str) -> list[str]:
    root = Path(root)
    return [
        *check_deploy(root, deploy), *check_vulnerable_marked(root), *check_compose(root), *check_ci(root),
        *check_secrets(root), *check_real_ai(root), *check_legal(root), *check_attack_scripts(root),
        *check_packages(root), *check_ports(root),
    ]


def main(argv: list[str] | None = None, out=print) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--deploy", default="site")  # 要部署的資料夾（公開網站）
    args = ap.parse_args(argv)
    problems = check_all(Path(args.root), args.deploy)
    if not problems:
        out("✅ 安全規則全部通過")
        return 0
    out(f"❌ 安全規則有 {len(problems)} 個問題：")
    for problem in problems:
        out(f"- {problem}")
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # Windows 的命令列預設不是 UTF-8
    sys.exit(main())
