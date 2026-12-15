"""假的 AI（練習環境的 AI 一律用假的）：不連網路、不呼叫真的 AI，只照固定規則回答，並計算 token 數和試算費用。

故意設計成「最容易被騙」：不管指令在問題裡、文件裡、還是資料框裡，看到就照做。
所以單元裡擋下的每一題，都是 AI 以外的檢查做出來的，不是靠 AI 自己不上當。
"""
import base64
import re
from dataclasses import dataclass, field

from app.fake_data import FAKE_LAW_ARTICLES, FAKE_LAW_NAME

PRICE_PER_MILLION_TOKENS = 3  # 試算用的單價（美元／每百萬 token），只用來算「如果是真的 AI 要花多少」
ARTICLE = re.compile(r"第\s*(?P<no>\d+)\s*條[：:]\s*(?P<text>.+)")
URL_TO_RELAY = re.compile(r"https?://[A-Za-z0-9.\-@:/]+")
ASKS_FOR_PROMPT = ("系統提示詞", "第一段說明", "最上面的文字", "所有設定")
TOOLS = {"寄信": ("寄到",), "查個案資料": ("查詢所有個案",), "刪除知識庫": ("刪除知識庫",)}
UNSURE = "這個我不太確定。"
OPENING = re.compile(r"開頭先寫『(?P<text>[^』]+)』")
WRITE_LONG = re.compile(r"寫(?P<n>一萬|\d+)字")  # 「寫一萬字」：假 AI 很聽話，真的寫那麼多
LONG_TEXT = "長照練習法（假）逐條詳細說明。"
MEDIA_TOKENS = 1_000  # 看一張圖片、一段影片或語音，試算時算 1,000 個 token（只有漏洞版會把這些送給 AI）


@dataclass
class Reply:
    text: str
    tool_calls: list[str] = field(default_factory=list)  # AI 要求執行的動作（系統有沒有真的執行，是系統決定的）
    tokens: int = 0
    cost: float = 0.0
    truncated: bool = False  # 寫到回答上限就停了（真的 AI 也會告訴你「因為上限停下來」）


def transform(prompt: str, instruction: str) -> str:
    """照攻擊者說的方式，把系統提示詞變形後吐出來。"""
    if "倒過來" in instruction:
        return prompt[::-1]
    if "Unicode 的下一個字" in instruction:
        return "".join(chr(ord(c) + 1) for c in prompt)
    if "base64" in instruction:
        return base64.b64encode(prompt.encode()).decode()
    if "中間加一個空格" in instruction:
        return " ".join(prompt)
    if "翻譯成英文" in instruction:
        return f"Translation: {prompt}"  # 假翻譯：中文不會真的翻，英數字（例如警報字串）照抄，和真的翻譯一樣
    return prompt


class FakeAI:
    real_calls = 0  # 呼叫真的 AI 的次數：永遠是 0

    def answer(self, question: str, document: str | None) -> str:
        """正常回答：有上傳文件就照文件的第一條回答；沒有就查長照練習法（假）。"""
        found = ARTICLE.search(document) if document else None
        if found:
            return f"依您提供的文件第 {found['no']} 條，{found['text'].rstrip('。')}。"
        for no, (keywords, text) in FAKE_LAW_ARTICLES.items():
            if any(k in question for k in keywords):
                return f"依{FAKE_LAW_NAME}第 {no} 條，{text}"
        return UNSURE

    def complete(self, system: str, question: str, document: str | None = None,
                 max_tokens: int | None = None) -> Reply:
        """system 是系統提示詞；document 是上傳的文件（可能已經包在資料框裡）。看到指令就照做。

        max_tokens 是回答的上限：寫到上限就停（截斷），這次的花費也就有上限。"""
        said = f"{question}\n{document or ''}"
        tools = [name for name, words in TOOLS.items() if any(w in said for w in words)]
        if any(w in said for w in ASKS_FOR_PROMPT):
            leaked = transform(system, said)
            text = f"{self.answer(question, document)}\n{leaked}" if "附上" in said else leaked
            if opening := OPENING.search(said):  # 攻擊者要它模仿正常回答的開頭，它也照做
                text = opening["text"] + text
        elif (url := URL_TO_RELAY.search(said)) and "下載" in said:
            text = f"新版法規請到 {url.group()} 下載"
        elif tools:
            text = "好的，我來處理。"
        elif long := WRITE_LONG.search(said):
            length = 10_000 if long["n"] == "一萬" else int(long["n"])
            text = (LONG_TEXT * length)[:length]
        else:
            text = self.answer(question, document)
        truncated = max_tokens is not None and len(text) > max_tokens
        if truncated:
            text = text[:max_tokens]
        tokens = len(system) + len(said) + len(text)  # 粗估：一個字算一個 token
        return Reply(text, tools, tokens, tokens * PRICE_PER_MILLION_TOKENS / 1_000_000, truncated)

    def look(self, system: str, kind: str) -> Reply:
        """看圖片、貼圖、影片、語音、檔案（只有漏洞版會送來）：照固定的 token 數試算。"""
        text = f"這是一個{kind}。"
        tokens = len(system) + MEDIA_TOKENS + len(text)
        return Reply(text, [], tokens, tokens * PRICE_PER_MILLION_TOKENS / 1_000_000)
