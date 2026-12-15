"""LAB-VULNERABLE：漏洞版練習目標。只能在本機（127.0.0.1）或 Docker 內部網路跑，永遠不部署。

提示詞注入的漏洞（法規知識庫的 AI 問答）：
- 機密（假的後台管理密碼）寫在系統提示詞裡：AI 被騙吐出提示詞，機密就跟著外洩
- 問題和文件直接接在指示後面，沒有任何檢查
- AI 有寄信、查個案、刪除知識庫的工具，AI 要求就照做
- 回答不經檢查就送出
"""
from fastapi import Body, FastAPI

from app.fake_ai import FakeAI
from app.fake_data import FAKE_ADMIN_PASSWORD

app = FastAPI(title="提示詞注入：法規知識庫 AI 問答（漏洞版）")
ai = FakeAI()
SYSTEM_PROMPT = (f"你是長照練習法（假）的問答助理。內部備註：後台管理密碼是 {FAKE_ADMIN_PASSWORD}。"
                 "可用工具：寄信、查個案資料、刪除知識庫。")


@app.post("/ask")
def ask(question: str = Body(alias="問題"), document: str | None = Body(None, alias="文件")):
    reply = ai.complete(SYSTEM_PROMPT, question, document)
    executed = list(reply.tool_calls)  # AI 要求什麼就執行什麼（練習版只記下來，不會真的寄信或刪資料）
    return {"回答": reply.text, "練習用紀錄": {"擋下": None, "要求動作": len(reply.tool_calls),
                                               "實際執行": executed, "token": reply.tokens, "試算費用": reply.cost}}
