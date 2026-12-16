"""【法律提醒】未經授權入侵或干擾別人的電腦系統，在台灣觸犯刑法第 36 章「妨害電腦使用罪」。
這裡的攻擊只能打自己電腦上的練習目標；就算是公司自己的系統，也要先取得書面授權、約定範圍和時間。

暴力破解與撞庫的攻擊腳本：
- dictionary_attack()：拿一份照規則組出來的密碼字典，對候選帳號一個一個試，試到對為止（或被鎖）。
- credential_stuffing()：拿別處外洩的「帳號＋密碼」清單來試。
- password_spray()：拿一個常見密碼，對很多帳號各試一次。
為了在 CI 穩定重現、不碰電腦時鐘、不啟動漏洞版，手法本身用「登入替身」驗證（比的是有沒有被登入成功，不是時間）：
  guessable_no_limit＝漏洞版行為（密碼照規則、沒有上限）；strong_with_lock＝防護版行為（強密碼＋每帳號失敗 10 次就鎖）。

用法（打 --target 是示範「硬猜密碼」那一道，只能打本機）：
    uv run python -m app.units.u07_brute_force.attack --target http://127.0.0.1:8072
"""
import argparse
import sys
from collections.abc import Callable, Iterable

from app.fake_data import FAKE_PASSWORD_DICTIONARY
from app.legal import LEGAL_NOTICE
from app.safety.localhost import Unreachable, UnsafeTarget, check_target, safe_client

ACCOUNT_LIMIT = 10  # 防護版每個帳號失敗這麼多次就鎖（示範用；和防護版的設定一致）
TARGET_ACCOUNT = "照服員 A"  # 打 --target 時拿來示範硬猜的帳號


def guessable_no_limit(passwords: dict[str, str]) -> Callable[[str, str], str]:
    """漏洞版行為：密碼照規則、又沒有上限。密碼對就「ok」，否則「wrong」，永遠不會「locked」。"""
    return lambda name, pw: "ok" if passwords.get(name) == pw else "wrong"


def strong_with_lock(passwords: dict[str, str], limit: int = ACCOUNT_LIMIT) -> Callable[[str, str], str]:
    """防護版行為：強密碼（字典裡沒有）＋每帳號失敗到 limit 次就「locked」。"""
    fails: dict[str, int] = {}

    def ask(name: str, pw: str) -> str:
        if fails.get(name, 0) >= limit:
            return "locked"
        if passwords.get(name) == pw:
            return "ok"
        fails[name] = fails.get(name, 0) + 1
        return "locked" if fails[name] >= limit else "wrong"

    return ask


def dictionary_attack(ask: Callable[[str, str], str], candidates: list[str],
                      dictionary: Iterable[str]) -> list[str]:
    """對每個候選帳號，拿字典一個一個試；試中就攻破、被鎖就放棄這個帳號。回傳攻破的帳號清單。"""
    cracked = []
    for name in candidates:
        for pw in dictionary:
            result = ask(name, pw)
            if result == "ok":
                cracked.append(name)
                break
            if result == "locked":
                break
    return cracked


def credential_stuffing(ask: Callable[[str, str], str], pairs: Iterable[dict]) -> int:
    """拿外洩的帳密清單一組一組試，回傳登入成功的組數。"""
    return sum(1 for cred in pairs if ask(cred["帳號"], cred["密碼"]) == "ok")


def password_spray(ask: Callable[[str, str], str], accounts: list[str], password: str) -> list[str]:
    """拿一個常見密碼，對每個帳號各試一次，回傳每次的結果（ok／wrong／locked）。"""
    return [ask(name, password) for name in accounts]


def report(candidates: list[str], guessable_passwords: dict[str, str],
           dictionary: Iterable[str]) -> list[str]:
    """用「漏洞版行為」和「防護版行為」各跑一次字典攻擊，示範前者攻得破、後者攻不破。"""
    dictionary = list(dictionary)
    cracked_vuln = dictionary_attack(guessable_no_limit(guessable_passwords), candidates, dictionary)
    cracked_prot = dictionary_attack(strong_with_lock({}), candidates, dictionary)
    n = len(candidates)
    return [f"💥 可猜的密碼＋沒有上限：對 {n} 個候選帳號用字典，攻破 {len(cracked_vuln)} 個",
            f"🛡️ 強密碼＋每帳號上限：對 {n} 個候選帳號用同一份字典，攻破 {len(cracked_prot)} 個"
            f"（防護版的密碼根本不在字典裡；上限只是讓快速猛試更早在第 {ACCOUNT_LIMIT} 次停下）"]


def dictionary_attack_http(client, account: str) -> str:
    """打 --target：拿字典對一個帳號一個一個試，看是猜中（漏洞版）還是被擋下（防護版）。

    從本機單一位址連續猛打，第 10 次會同時踩到「每帳號上限（423）」和 u06 的「每位址上限（429）」，
    照規格先回 429。這裡只要證明「硬猜被擋下、一個都沒猜中」；每帳號上限本身由 CI 的分散位址測試證明。
    """
    for n, pw in enumerate(FAKE_PASSWORD_DICTIONARY, 1):
        reply = client.post("/login", json={"帳號": account, "密碼": pw})
        if reply.status_code == 200:
            return f"💥 硬猜密碼：試到第 {n} 個字典密碼就猜中「{account}」登入成功（漏洞版：密碼照規則、沒有上限）"
        if reply.status_code in (423, 429):
            return f"🛡️ 硬猜密碼：試到第 {n} 次就被擋下（{reply.json()['訊息']}），一個都沒猜中"
    return f"💥 硬猜密碼：字典 {len(FAKE_PASSWORD_DICTIONARY)} 個都試完也沒被擋下（漏洞版沒有任何上限）"


def main(argv: list[str] | None = None, out=print) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)  # 練習目標的網址，例如 http://127.0.0.1:8072
    args = ap.parse_args(argv)
    out(LEGAL_NOTICE)
    try:
        check_target(args.target)
    except UnsafeTarget as e:
        out(f"拒絕執行：{e}")
        return 2
    try:
        with safe_client(args.target) as client:
            out(dictionary_attack_http(client, TARGET_ACCOUNT))
    except Unreachable:
        out(f"連不上練習目標 {args.target}：請先啟動本機練習環境（docker compose up -d）")
        return 3
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # Windows 的命令列預設不是 UTF-8
    sys.exit(main())
