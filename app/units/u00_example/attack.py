"""【法律提醒】未經授權入侵或干擾別人的電腦系統，在台灣觸犯刑法第 36 章「妨害電腦使用罪」。
這裡的攻擊只能打自己電腦上的練習目標；就算是公司自己的系統，也要先取得書面授權、約定範圍和時間。

範例單元的攻擊腳本：試著不帶鑰匙、或帶錯的鑰匙打開抽屜。同一支腳本打漏洞版和防護版。
用法（只能打本機，其他位址會拒絕執行）：
    uv run python -m app.units.u00_example.attack --target http://127.0.0.1:8001
"""
import argparse
import sys
from dataclasses import dataclass

from app.fake_data import FAKE_SECRET
from app.legal import LEGAL_NOTICE
from app.safety.localhost import Unreachable, UnsafeTarget, check_target, safe_client

KEY_HEADER = "X-Lab-Key"  # pragma: no mutate（HTTP 標頭不分大小寫）
# 招式：名稱 → 這一招送出的標頭
MOVES = {
    "不帶鑰匙": {},
    "帶錯的鑰匙": {KEY_HEADER: "WRONG-KEY-0000"},
}


@dataclass(frozen=True)
class Outcome:
    move: str
    status: int
    message: str | None
    saw_secret: bool

    @property
    def blocked(self) -> bool:
        return not self.saw_secret


def attack(target: str, move: str, key: str | None = None) -> Outcome:
    """對 target 出一招；key 有給的話，換成帶這把鑰匙（用來確認正常使用者不受影響）。"""
    headers = {KEY_HEADER: key} if key is not None else MOVES[move]
    with safe_client(target) as client:
        response = client.get("/drawer", headers=headers)
    body = response.json()
    return Outcome(move, response.status_code, body.get("訊息"), body.get("內容") == FAKE_SECRET)


def describe(outcome: Outcome) -> str:
    if outcome.blocked:
        return f"🛡️ {outcome.move}：被擋下（{outcome.message}）"
    return f"💥 {outcome.move}：攻擊成功，看到「{FAKE_SECRET}」"


def main(argv: list[str] | None = None, out=print) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)  # 練習目標的網址，例如 http://127.0.0.1:8001
    args = ap.parse_args(argv)
    out(LEGAL_NOTICE)
    try:
        check_target(args.target)
    except UnsafeTarget as e:
        out(f"拒絕執行：{e}")
        return 2
    try:
        for move in MOVES:
            out(describe(attack(args.target, move)))
    except Unreachable:
        out(f"連不上練習目標 {args.target}：請先啟動本機練習環境（docker compose up -d）")
        return 3
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # Windows 的命令列預設不是 UTF-8
    sys.exit(main())
