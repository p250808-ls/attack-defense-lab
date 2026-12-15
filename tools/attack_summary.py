"""攻擊防護報表：從測試結果算出「N 種攻擊，全部擋下」（關卡的一部分）。

用法：python tools/attack_summary.py report.json   （report.json 是 pytest --cucumberjson 產生的）

規格裡標了 @attack 的場景，每一個例子列算一種攻擊；那個場景每一句都通過，才算「擋下」。
全部擋下回 0；有沒擋下的、或一種攻擊都沒找到（代表規格沒接上），回 1。

標了 @已知擋不住 的場景（例如提示詞注入題庫裡擋不住的題目）不算進上面的攻擊數，另外加一行
「另有 N 種已知擋不住（確認沒有傷害）」；這些場景檢查的是「沒有機密外洩、沒有執行動作」，
有任何一句沒通過（代表可能造成傷害），一樣回 1。
"""
import json
import sys

KNOWN_GAP = "已知擋不住"


def attacks(results: list[dict], tag: str = "attack") -> list[dict]:
    found = []
    for feature in results:
        for element in feature.get("elements", []):
            if not any(t.get("name") == tag for t in element.get("tags", [])):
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
    gaps = attacks(results, KNOWN_GAP)
    harmless = sum(g["blocked"] for g in gaps)  # 「已知擋不住」場景每一句都通過 = 確認沒有傷害
    extra = []
    if gaps and harmless == len(gaps):
        extra = [f"另有 {len(gaps)} 種已知擋不住（確認沒有傷害）"]
    elif gaps:
        extra = [f"❌ 另有 {len(gaps)} 種已知擋不住，其中 **{len(gaps) - harmless} 種沒通過「沒有傷害」的檢查**"]
    rows += [f"| {g['unit']} | {g['attack']} | {'⚠️ 已知擋不住（沒有傷害）' if g['blocked'] else '💥 可能造成傷害'} |"
             for g in gaps]
    note = "\n每一種攻擊都用同一支攻擊腳本，對防護版實際打一次（CI 只打防護版；漏洞版只在本機跑）。\n"
    ok = blocked == len(found) and harmless == len(gaps)
    return "\n".join([head, *extra, "", *rows]) + "\n" + note, 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    with open(args[0], encoding="utf-8") as f:
        text, code = summary(json.load(f))
    sys.stdout.reconfigure(encoding="utf-8")
    print(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
