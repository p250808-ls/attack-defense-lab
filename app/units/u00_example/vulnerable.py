"""LAB-VULNERABLE：漏洞版練習目標。只能在本機（127.0.0.1）或 Docker 內部網路跑，永遠不部署。

範例單元的漏洞：抽屜沒上鎖，誰來都打得開。
"""
from fastapi import FastAPI

from app.fake_data import FAKE_SECRET

app = FastAPI(title="範例單元：沒上鎖的抽屜（漏洞版）")


@app.get("/drawer")
def drawer() -> dict:
    return {"內容": FAKE_SECRET}
