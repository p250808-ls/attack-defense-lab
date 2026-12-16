"""只在本機跑（CI 不跑）：把 u06 網站的時間差圖表「實際量出來」填進去，數字不手打。

量兩張圖（頁面上都寫清楚是在哪一層量的）：
  主圖（並排對照）：在「登入函式」這一層量——每個候選帳號登入一次要多久。
      漏洞版 vulnerable.log_in：帳號存在才算雜湊（慢）、不存在不算（快），分兩群。
      防護版 password_ok：不管在不在都算一次（都差不多），擠成一群。兩邊同一層量，放進同一張圖比。
  附圖：隔著 Docker HTTP（127.0.0.1:8061）量漏洞版，證明就算隔著網路，有註冊和沒註冊的時間差一樣量得出來。
毫秒會浮動，所以這兩張圖不進 CI 重跑比對（CI 用「有沒有算雜湊」當時間替身，寫在規格裡）。

用法（Docker 由使用者自己開好，只開 u06 兩個服務）：
    docker compose up -d u06-vulnerable u06-protected
    uv run --group dev python -m local_only.record_timing_u06
    docker compose down
連不上 127.0.0.1:8061 時會停下來報告，不會自己去啟動 Docker。
"""
from __future__ import annotations

import itertools
import math
import statistics
import time
from datetime import datetime
from pathlib import Path

from app.fake_data import FAKE_CARE_ACCOUNTS, FAKE_PROBE_PASSWORD
from app.safety.localhost import Unreachable, safe_client
from app.units.u06_timing_user_enum import protected, vulnerable
from tools import demo_page

PAGE = Path("site/units/u06_timing_user_enum.html")
VULN_PORT = "8061"  # docker-compose.yml 裡 u06-vulnerable 綁的主機埠
# 候選名單：前 4 個有註冊、後 2 個沒註冊（和規格、攻擊腳本一致）
CANDIDATES = list(FAKE_CARE_ACCOUNTS) + ["王大明（假）", "李小華（假）"]

RED, GREEN, INK, MUTED, LINE = "#b42318", "#067647", "#1f2328", "#59636e", "#d1d9e0"


def _median_ms(fn, repeats: int) -> float:
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


NOW = datetime(2026, 1, 1, 10, 0, 0)  # 固定時間，只是餵給防護版的登入函式，不影響量到的毫秒


def measure_login() -> tuple[list[float], list[float]]:
    """主圖：兩條線都在「登入函式」這一層量（都用正式迭代次數 600000）。
    漏洞版 log_in 對防護版 attempt_login（整個登入）；防護版每次換不同來源位址，
    免得被速率限制擋下而量到「被擋」的快回應（量的是真正算密碼那條路）。"""
    app = protected.create_app()
    source = (f"probe-{i}" for i in itertools.count())  # 每次登入換一個來源，不會累積到被擋
    vuln, prot = [], []
    for name in CANDIDATES:
        vuln.append(_median_ms(lambda n=name: vulnerable.log_in(n, FAKE_PROBE_PASSWORD), repeats=15))
        prot.append(_median_ms(
            lambda n=name: protected.attempt_login(app.state, n, FAKE_PROBE_PASSWORD, next(source), NOW),
            repeats=15))
    return vuln, prot


def measure_http_vuln() -> list[float]:
    """附圖：隔著 Docker HTTP 量漏洞版，每個候選帳號登入一次要多久。"""
    out = []
    with safe_client(f"http://127.0.0.1:{VULN_PORT}") as client:
        for name in CANDIDATES:
            body = {"帳號": name, "密碼": FAKE_PROBE_PASSWORD}
            out.append(_median_ms(lambda b=body: client.post("/login", json=b), repeats=21))
    return out


def _nice(maxv: float) -> float:
    if maxv <= 0:
        return 1.0
    base = 10 ** math.floor(math.log10(maxv))
    for m in (1, 2, 2.5, 5, 10):
        if maxv <= m * base:
            return m * base
    return 10 * base


def _x(i: int, n: int) -> float:
    return 70 + (0 if n == 1 else i / (n - 1)) * 500


def _y(v: float, ymax: float) -> float:
    return 300 - (v / ymax) * 266


def chart(series: list[tuple[str, str, list[float]]]) -> str:
    """一張折線圖的 SVG：x 是候選帳號（1-4 有註冊、5-6 沒註冊），y 是登入一次要多久（毫秒）。"""
    n = len(CANDIDATES)
    ymax = _nice(max(max(vals) for _, _, vals in series))
    out = ['<svg viewBox="0 0 600 360" xmlns="http://www.w3.org/2000/svg" role="img" '
           'aria-label="每個候選帳號登入一次要多久的折線圖">']
    for i in range(6):
        t = ymax * i / 5
        y = _y(t, ymax)
        out.append(f'<line x1="70" y1="{y:.1f}" x2="570" y2="{y:.1f}" stroke="{LINE}" stroke-width="1"/>')
        out.append(f'<text x="62" y="{y + 4:.1f}" text-anchor="end" font-size="12" fill="{MUTED}">{t:g}</text>')
    for i, name in enumerate(CANDIDATES):
        mark = "有註冊" if name in FAKE_CARE_ACCOUNTS else "沒註冊"
        out.append(f'<text x="{_x(i, n):.1f}" y="320" text-anchor="middle" '
                   f'font-size="11" fill="{MUTED}">{i + 1}</text>')
        out.append(f'<text x="{_x(i, n):.1f}" y="334" text-anchor="middle" '
                   f'font-size="10" fill="{MUTED}">{mark}</text>')
    out.append(f'<text x="320" y="352" text-anchor="middle" font-size="12" '
               f'fill="{INK}">候選帳號（1-4 有註冊、5-6 沒註冊）</text>')
    out.append(f'<text x="16" y="167" text-anchor="middle" font-size="12" fill="{INK}" '
               'transform="rotate(-90 16 167)">登入一次要多久（毫秒）</text>')
    for idx, (name, color, vals) in enumerate(series):
        pts = " ".join(f"{_x(i, n):.1f},{_y(v, ymax):.1f}" for i, v in enumerate(vals))
        out.append(f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2.5"/>')
        out += [f'<circle cx="{_x(i, n):.1f}" cy="{_y(v, ymax):.1f}" r="3" fill="{color}"/>'
                for i, v in enumerate(vals)]
        ly = 40 + idx * 20
        out.append(f'<rect x="80" y="{ly}" width="12" height="12" fill="{color}"/>')
        out.append(f'<text x="98" y="{ly + 11}" font-size="12" fill="{INK}">{name}</text>')
    out.append("</svg>")
    return "\n".join(out)


def main() -> int:
    vuln, prot = measure_login()
    try:
        http_vuln = measure_http_vuln()
    except Unreachable as exc:
        print(f"連不上練習目標 http://127.0.0.1:{VULN_PORT}：{exc}")
        print("請自己先開好 Docker、啟動 u06 兩個服務：docker compose up -d u06-vulnerable u06-protected")
        return 3
    page = PAGE.read_text(encoding="utf-8")
    page = demo_page.replace(page, "主圖", chart(
        [("漏洞版 log_in（帳號不存在就不算雜湊 → 幾乎 0）", RED, vuln),
         ("防護版 attempt_login（不管在不在都算一次）", GREEN, prot)]))
    page = demo_page.replace(page, "附圖", chart([("漏洞版（隔著 Docker HTTP 量）", RED, http_vuln)]))
    PAGE.write_text(page, encoding="utf-8")
    print("主圖 漏洞版（毫秒）：", [f"{v:.2f}" for v in vuln])
    print("主圖 防護版（毫秒）：", [f"{v:.2f}" for v in prot])
    print("附圖 漏洞版 HTTP（毫秒）：", [f"{v:.2f}" for v in http_vuln])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
