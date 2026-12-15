# 第 1 階段第 1 題：越權查看（照服紀錄系統）

> 【法律提醒】未經授權入侵或干擾別人的電腦系統，在台灣觸犯刑法第 36 章「妨害電腦使用罪」。
> 這裡的攻擊只能打自己電腦上的練習目標；就算是公司自己的系統，也要先取得書面授權、約定範圍和時間。

| 段落 | 內容 |
|---|---|
| 理論 | 系統只檢查「有沒有登入」，沒檢查「這筆是不是你的」，把網址上的紀錄編號改掉就看到別人的資料 |
| 攻擊方 | 照服員 A 用自己的帳號出五招：打開 B 的紀錄、編號從 1 試到 100、篩選指定 B、改 B 的紀錄、刪 B 的紀錄 |
| 防守方 | 每次檢查「是不是你負責的（督導：是不是你督導的照服員的）」；編號改用亂數；別人的和不存在的回同一句「查無此紀錄」 |
| 守門員 | `specs/u01_越權查看.feature`：11 種攻擊，CI 每次都用同一支攻擊腳本重打防護版 |

假資料在 `app/fake_data.py`：照服員 A（陳阿公，2 筆）、照服員 B（林阿嬤，3 筆）、甲據點督導（督導 A、B）、乙據點督導（別的據點）。
登入用請求標頭 `X-Lab-User` 帶假的登入代號（例如 `FAKE-LOGIN-CAREGIVER-A`）。

| 網址 | 用途 |
|---|---|
| `GET /records` | 我的紀錄列表；`?caregiver=照服員 B` 篩選 |
| `GET /records/{編號}` | 打開一筆紀錄 |
| `PUT /records/{編號}` | 修改內容（`{"內容": "..."}`） |
| `DELETE /records/{編號}` | 刪除（防護版：照服紀錄不能刪除） |

## 自己動手打（只能打本機）

```powershell
docker compose up -d                     # 漏洞版在 127.0.0.1:8011，防護版在 127.0.0.1:8012
uv run python -m app.units.u01_idor.attack --target http://127.0.0.1:8011   # 打漏洞版：被打穿
uv run python -m app.units.u01_idor.attack --target http://127.0.0.1:8012   # 打防護版：被擋下
docker compose restart u01-vulnerable    # 漏洞版的紀錄被改、被刪了，重開就恢復
docker compose down
```

不用 Docker 也可以：`uv run --group dev pytest local_only -s`（在本機同時啟動兩版，並排比對）。
重新錄製網站上的示範：`uv run --group dev python -m local_only.record_demo u01_idor`。
