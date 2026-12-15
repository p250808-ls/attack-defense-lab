"""攻擊腳本只能連本機的練習目標：其他位址一律拒絕執行。

攻擊腳本不可以自己 import httpx、requests 這類連線工具，一律用這裡的 safe_client（安全檢查會擋）。
safe_client 在每一次送出請求前都再檢查一次位址，所以就算腳本中途改連別的網址，也送不出去；
也不理會這台電腦設定的代理伺服器（trust_env=False），避免攻擊被代理伺服器帶到別的地方。
"""
from urllib.parse import urlsplit

import httpx

LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
REFUSE = "只能攻擊本機的練習目標（127.0.0.1、localhost），其他位址拒絕執行"


# 連不上練習目標（還沒啟動）時的錯誤；攻擊腳本不能自己 import httpx，從這裡拿
Unreachable = httpx.TransportError


class UnsafeTarget(ValueError):
    """str(錯誤) 就是給使用者看的原因。"""


def check_target(url: str) -> None:
    """位址不是本機的練習目標就丟出 UnsafeTarget。"""
    parts = urlsplit(str(url))
    if parts.scheme not in ("http", "https") or parts.username or parts.password or parts.hostname not in LOCAL_HOSTS:
        raise UnsafeTarget(f"{REFUSE}：{url}")


def _check_request(request: httpx.Request) -> None:
    check_target(str(request.url))


def safe_client(target: str) -> httpx.Client:
    """只能連 target（必須是本機）的連線工具；每次送出前都再檢查一次。"""
    check_target(target)
    return httpx.Client(
        base_url=target,
        trust_env=False,  # pragma: no mutate（False 和 None 效果一樣；拿掉它會被「代理伺服器」場景抓到）
        timeout=5,  # pragma: no mutate（等多久不影響安全）
        event_hooks={"request": [_check_request]},
    )
