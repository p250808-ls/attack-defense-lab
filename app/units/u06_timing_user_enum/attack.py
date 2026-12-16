"""【法律提醒】未經授權入侵或干擾別人的電腦系統，在台灣觸犯刑法第 36 章「妨害電腦使用罪」。
這裡的攻擊只能打自己電腦上的練習目標；就算是公司自己的系統，也要先取得書面授權、約定範圍和時間。

時間差試出帳號的攻擊腳本。核心是 enumerate_accounts()：拿一份候選帳號名單，一個一個試，
看哪些「回得比較慢」（有算密碼雜湊）就是有註冊的帳號。全程只送一個固定假密碼，不猜密碼。
  真實世界裡的「訊號」是回應時間（帳號存在才算雜湊、回得慢）；這裡為了在 CI 穩定重現、不碰電腦時鐘，
  用一個「登入」當訊號的替身：會洩漏的登入回報「有沒有真的算密碼雜湊」，固定時間的登入不管帳號在不在都回報「有算」。
攻擊腳本不知道任何帳號的密碼：它送的永遠是固定假密碼 FAKE_PROBE_PASSWORD。

用法（打 --target 是示範速率限制那一道，只能打本機）：
    uv run python -m app.units.u06_timing_user_enum.attack --target http://127.0.0.1:8062
真的毫秒時間只在本機和 Docker 量、錄進網站；CI 用上面的「登入替身」證明手法，不量真的時間。
"""
import argparse
import sys
from collections.abc import Callable, Iterable

from app.fake_data import FAKE_PROBE_PASSWORD
from app.legal import LEGAL_NOTICE
from app.safety.localhost import Unreachable, UnsafeTarget, check_target, safe_client

MAX_SENDS = 12  # 打 --target 時最多試幾次（防護版第 10 次就會擋下）


def leaky_oracle(existing: Iterable[str]) -> Callable[[str, str], float]:
    """會洩漏的登入：帳號存在就算一次密碼雜湊（回報 1.0＝有算），不存在就不算（回報 0.0）。"""
    exists = set(existing)
    return lambda name, password: 1.0 if name in exists else 0.0


def consttime_oracle(existing: Iterable[str]) -> Callable[[str, str], float]:
    """固定時間的登入：不管帳號存不存在都算一次密碼雜湊（一律回報 1.0＝有算）。"""
    return lambda name, password: 1.0


def enumerate_accounts(ask: Callable[[str, str], float], candidates: list[str]) -> tuple[list[str] | None, int]:
    """拿候選名單一個一個試，每次都送固定假密碼。回傳（試出存在的帳號，或 None 代表分不出；一共試了幾次）。
    如果每個候選回報的訊號都一樣（分不出高下），代表登入沒有洩漏，放棄。"""
    # 每個候選送一次固定假密碼（登入替身不看密碼，送什麼都一樣）
    tried = [(name, ask(name, FAKE_PROBE_PASSWORD)) for name in candidates]  # pragma: no mutate（替身不看密碼）
    queries = len(tried)
    if len({signal for _, signal in tried}) == 1:  # 全都一樣 → 沒有訊號，分不出哪些存在
        return None, queries
    return [name for name, signal in tried if signal > 0], queries


def report(candidates: list[str], existing: Iterable[str]) -> list[str]:
    """用「會洩漏的登入」和「固定時間的登入」各跑一次，示範前者試得出、後者試不出。
    existing 是伺服器才知道的「有註冊的帳號」，這裡由呼叫端（測試／示範）提供給登入替身，攻擊腳本本身不知道。"""
    found, _ = enumerate_accounts(leaky_oracle(existing), candidates)
    n = len(candidates)
    k = len(found)  # report 一定用會洩漏的登入，found 必是存在帳號的清單（不會是 None）
    return [f"💥 會洩漏的登入：試了 {n} 個候選帳號，試出 {k} 個真的存在（沒用到任何密碼）",
            f"🛡️ 固定時間的登入：試了 {n} 個候選帳號，分不出哪些存在"]


# 送出的帳號和密碼都是固定假的（要的是「有沒有被擋下」，不是真的登入），改了不影響結果（等效變異）。
PROBE_LOGIN = {"帳號": "王大明（假）", "密碼": FAKE_PROBE_PASSWORD}  # pragma: no mutate（內容用不到）


def rate_limit_probe(client) -> str:
    """打 --target：一直用同一個候選帳號登入失敗，看試到第幾次被擋下（防護版有速率限制，漏洞版沒有）。"""
    for n in range(1, MAX_SENDS + 1):
        reply = client.post("/login", json=PROBE_LOGIN)  # pragma: no mutate（帳密用不到；路徑由 main 測試顧）
        if reply.status_code == 429:
            return f"🛡️ 一直試帳號會不會被擋：試到第 {n} 次就被擋下（{reply.json()['訊息']}）"
    return f"💥 一直試帳號會不會被擋：試了 {MAX_SENDS} 次都沒被擋下（沒有速率限制，可以一直試）"


def main(argv: list[str] | None = None, out=print) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)  # 練習目標的網址，例如 http://127.0.0.1:8062
    args = ap.parse_args(argv)
    out(LEGAL_NOTICE)
    try:
        check_target(args.target)
    except UnsafeTarget as e:
        out(f"拒絕執行：{e}")
        return 2
    try:
        with safe_client(args.target) as client:
            out(rate_limit_probe(client))
    except Unreachable:
        out(f"連不上練習目標 {args.target}：請先啟動本機練習環境（docker compose up -d）")
        return 3
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # Windows 的命令列預設不是 UTF-8
    sys.exit(main())
