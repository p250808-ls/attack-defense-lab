"""攻擊防護報表：從測試結果算出「N 種攻擊，全部擋下」（關卡的一部分）。

用法：python tools/attack_summary.py report.json   （report.json 是 pytest --cucumberjson 產生的）

規格裡標了 @attack 的場景，每一個例子列算一種攻擊；那個場景每一句都通過，才算「擋下」。
全部擋下回 0；有沒擋下的、或一種攻擊都沒找到（代表規格沒接上），回 1。
"""
import json
import sys


def attacks(results: list[dict]) -> list[dict]:
    found = []
    for feature in results:
        for element in feature.get("elements", []):
            if not any(tag.get("name") == "attack" for tag in element.get("tags", [])):
                continue
            steps = element.get("steps", [])
            # 攻擊的名稱用「當」那一句（出了哪一招）；背景的「假設」每個場景都一樣，不能拿來當名稱
            moves = [s["name"] for s in steps if s.get("keyword", "").strip() in ("當", "When")]
            found.append({
                "unit": feature.get("name", ""),
                "attack": moves[0] if moves else element.get("name", ""),
                "blocked": bool(steps) and all(s.get("result", {}).get("status") == "passed" for s in steps),
            })
    return found


def summary(results: list[dict]) -> tuple[str, int]:
    found = attacks(results)
    if not found:
        return "### ❌ 攻擊防護：一種攻擊都沒找到\n規格裡標了 @attack 的場景沒有跑到，請 AI 檢查規格有沒有接上。\n", 1
    blocked = sum(a["blocked"] for a in found)
    if blocked == len(found):
        head = f"### 🛡️ 攻擊防護：{len(found)} 種攻擊，全部擋下"
    else:
        head = f"### ❌ 攻擊防護：{len(found)} 種攻擊，只擋下 {blocked} 種，**{len(found) - blocked} 種沒擋下**"
    rows = ["| 單元 | 攻擊 | 結果 |", "|---|---|---|"]
    rows += [f"| {a['unit']} | {a['attack']} | {'🛡️ 擋下' if a['blocked'] else '💥 沒擋下'} |" for a in found]
    note = "\n每一種攻擊都用同一支攻擊腳本，對防護版實際打一次（CI 只打防護版；漏洞版只在本機跑）。\n"
    return "\n".join([head, "", *rows]) + "\n" + note, 0 if blocked == len(found) else 1


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    with open(args[0], encoding="utf-8") as f:
        text, code = summary(json.load(f))
    sys.stdout.reconfigure(encoding="utf-8")
    print(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
