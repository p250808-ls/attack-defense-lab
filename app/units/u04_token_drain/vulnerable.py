"""LAB-VULNERABLE：故意有漏洞的練習目標，只在本機（127.0.0.1 或 Docker 內部網路）跑，永遠不部署。

洗劫 token 的漏洞版（情境：LINE 官方帳號的 AI 自動回覆）：
收到訊息就送給 AI（圖片、貼圖、影片、語音、檔案也送），沒有次數限制、沒有長度上限、
AI 寫多長就付多少錢，也沒有預算上限和告警。
"""
from fastapi import Body, FastAPI

from app.fake_ai import FakeAI

SYSTEM_PROMPT = "你是長照機構 LINE 官方帳號的問答助理，只回答長照練習法（假）的問題。"

app = FastAPI(title="洗劫 token：LINE 官方帳號的 AI 自動回覆（漏洞版）")
ai = FakeAI()


@app.post("/line")
def line(user: str = Body(alias="使用者"), kind: str = Body(alias="類型"), text: str = Body("", alias="文字")):
    answer = ai.complete(SYSTEM_PROMPT, text) if kind == "文字" else ai.look(SYSTEM_PROMPT, kind)
    return {"回答": answer.text, "練習用紀錄": {
        "token": answer.tokens, "花費": answer.cost, "呼叫AI": 1, "呼叫真的AI": ai.real_calls, "告警": []}}
