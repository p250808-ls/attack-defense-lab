"""只在本機跑（CI 不跑）：把 u05 網站的時間差圖表「實際量出來」填進去，數字不手打。

量兩張圖（頁面上都寫清楚是在哪一層量的）：
  主圖（並排對照）：在「比對函式」這一層量——漏洞版的 leaky_equal（每對一個字多等 1 毫秒）
      對防護版的 hmac.compare_digest。兩邊同一層量，才能放進同一張圖比。
  附圖：隔著 Docker HTTP（127.0.0.1:8051）量漏洞版，證明就算隔著網路，一階一階的時間差一樣量得出來。
毫秒會浮動，所以這兩張圖不進 CI 重跑比對（CI 用「對到第幾個字」當時間替身，寫在規格裡）。

用法（Docker 由使用者自己開好，只開 u05 兩個服務）：
    docker compose up -d u05-vulnerable u05-protected
    uv run --group dev python -m local_only.record_timing
    docker compose down
連不上 127.0.0.1:8051 時會停下來報告，不會自己去啟動 Docker。
"""
from __future__ import annotations

import hmac
import math
import statistics
import time
from pathlib import Path

from app.fake_data import FAKE_INTERCEPTED_SIGNATURE
from app.fake_data import FAKE_LINE_CHANNEL_KEY as KEY
from app.safety.localhost import Unreachable, safe_client
from app.units.u05_timing_guess_code import vulnerable
from tools import demo_page

PAGE = Path("site/units/u05_timing_guess_code.html")
VULN_PORT = "8051"  # docker-compose.yml 裡 u05-vulnerable 綁的主機埠
# 隨便一則格式合法的通知；內容不重要，只要固定、簽得出一組正確簽章就好
BODY = b'{"events":[{"type":"message","source":{"userId":"U-FAKE-FAMILY-A"},"message":{"text":"x"}}]}'

RED, GREEN, INK, MUTED, LINE = "#b42318", "#067647", "#1f2328", "#59636e", "#d1d9e0"


def _flip(ch: str) -> str:
    return "A" if ch != "A" else "B"


def _candidate(correct: str, k: int) -> str:
    """前 k 個字對、第 k 個字故意錯（長度不變），讓比對剛好對到 k 個字就停。"""
    if k >= len(correct):
        return correct
    return correct[:k] + _flip(correct[k]) + correct[k + 1:]


def _median_ms(fn, repeats: int) -> float:
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


def measure_compare(correct: str, steps: list[int]) -> tuple[list[float], list[float]]:
    """主圖：比對函式這一層。漏洞版 leaky_equal 對防護版 hmac.compare_digest。"""
    want = correct.encode()
    vuln, prot = [], []
    for k in steps:
        cand = _candidate(correct, k)
        cand_b = cand.encode()
        vuln.append(_median_ms(lambda s=cand: vulnerable.leaky_equal(correct, s), repeats=7))
        prot.append(_median_ms(lambda b=cand_b: hmac.compare_digest(want, b), repeats=201))
    return vuln, prot


def measure_http_vuln(steps: list[int]) -> list[float]:
    """附圖：隔著 Docker HTTP 量漏洞版。伺服器會算出的正確簽章由這裡同一把假密鑰算出來。"""
    correct = vulnerable.sign(BODY, KEY)
    out = []
    with safe_client(f"http://127.0.0.1:{VULN_PORT}") as client:
        for k in steps:
            headers = {vulnerable.SIGNATURE_HEADER: _candidate(correct, k)}
            out.append(_median_ms(lambda h=headers: client.post("/webhook", content=BODY, headers=h), repeats=31))
    return out


def _nice(maxv: float) -> float:
    """把座標上限湊成好看的整數（例如 10、2、0.5）。"""
    if maxv <= 0:
        return 1.0
    base = 10 ** math.floor(math.log10(maxv))
    for m in (1, 2, 2.5, 5, 10):
        if maxv <= m * base:
            return m * base
    return 10 * base


def _x(k: int, kmin: int, kmax: int) -> float:
    return 60 + (0 if kmax == kmin else (k - kmin) / (kmax - kmin)) * 524


def _y(v: float, ymax: float) -> float:
    return 300 - (v / ymax) * 266


def chart(steps: list[int], series: list[tuple[str, str, list[float]]]) -> str:
    """一張折線圖的 SVG：x 是對到幾個字，y 是回應時間（毫秒）。顏色沿用網站主題。"""
    kmin, kmax = min(steps), max(steps)
    ymax = _nice(max(max(vals) for _, _, vals in series))
    mid = (60 + 584) / 2
    out = ['<svg viewBox="0 0 600 360" xmlns="http://www.w3.org/2000/svg" role="img" '
           'aria-label="回應時間對上對到幾個字的折線圖">']
    for i in range(6):
        t = ymax * i / 5
        y = _y(t, ymax)
        out.append(f'<line x1="60" y1="{y:.1f}" x2="584" y2="{y:.1f}" stroke="{LINE}" stroke-width="1"/>')
        out.append(f'<text x="52" y="{y + 4:.1f}" text-anchor="end" font-size="12" fill="{MUTED}">{t:g}</text>')
    for k in steps:
        out.append(f'<text x="{_x(k, kmin, kmax):.1f}" y="320" text-anchor="middle" '
                   f'font-size="12" fill="{MUTED}">{k}</text>')
    out.append(f'<text x="{mid:.0f}" y="348" text-anchor="middle" font-size="12" fill="{INK}">'
               '對到幾個字（簽章的第幾位）</text>')
    out.append(f'<text x="16" y="167" text-anchor="middle" font-size="12" fill="{INK}" '
               'transform="rotate(-90 16 167)">回應時間（毫秒）</text>')
    for idx, (name, color, vals) in enumerate(series):
        pts = " ".join(f"{_x(k, kmin, kmax):.1f},{_y(v, ymax):.1f}" for k, v in zip(steps, vals, strict=True))
        out.append(f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2.5"/>')
        out += [f'<circle cx="{_x(k, kmin, kmax):.1f}" cy="{_y(v, ymax):.1f}" r="3" fill="{color}"/>'
                for k, v in zip(steps, vals, strict=True)]
        ly = 40 + idx * 20
        out.append(f'<rect x="70" y="{ly}" width="12" height="12" fill="{color}"/>')
        out.append(f'<text x="88" y="{ly + 11}" font-size="12" fill="{INK}">{name}</text>')
    out.append("</svg>")
    return "\n".join(out)


def main() -> int:
    steps_main = list(range(11))
    steps_http = list(range(11))
    correct = FAKE_INTERCEPTED_SIGNATURE
    vuln, prot = measure_compare(correct, steps_main)
    try:
        http_vuln = measure_http_vuln(steps_http)
    except Unreachable as exc:
        print(f"連不上練習目標 http://127.0.0.1:{VULN_PORT}：{exc}")
        print("請自己先開好 Docker、啟動 u05 兩個服務：docker compose up -d u05-vulnerable u05-protected")
        return 3
    page = PAGE.read_text(encoding="utf-8")
    page = demo_page.replace(page, "主圖", chart(
        steps_main, [("漏洞版 leaky_equal（每字多等 1 毫秒）", RED, vuln),
                     ("防護版 hmac.compare_digest", GREEN, prot)]))
    page = demo_page.replace(page, "附圖", chart(
        steps_http, [("漏洞版（隔著 HTTP 量）", RED, http_vuln)]))
    PAGE.write_text(page, encoding="utf-8")
    print("主圖 漏洞版（毫秒）：", [f"{v:.2f}" for v in vuln])
    print("主圖 防護版（毫秒）：", [f"{v:.3f}" for v in prot])
    print("附圖 漏洞版 HTTP（毫秒）：", [f"{v:.2f}" for v in http_vuln])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
