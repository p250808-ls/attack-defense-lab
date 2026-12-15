# local_only/：只在自己電腦上跑的前後對照

這裡的測試會在本機（127.0.0.1）**同時啟動漏洞版和防護版**，用同一支攻擊腳本兩邊都打，並排比對。
漏洞版不進 CI、不部署（安全檢查會擋下 CI 設定裡出現 `local_only`）。

```powershell
uv run --group dev pytest local_only -v
```
