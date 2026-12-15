# 資安攻防實證（attack-defense-lab）

> 【法律提醒】未經授權入侵或干擾別人的電腦系統，在台灣觸犯刑法第 36 章「妨害電腦使用罪」。
> 這裡的攻擊只能打自己電腦上的練習目標；就算是公司自己的系統，也要先取得書面授權、約定範圍和時間。

用「攻擊方、防守方」的實際攻防過程，證明 AI 寫的程式有做好資安防護，而且每次改版後都還擋得住。

| 讓人採信的條件 | 怎麼做到 |
|---|---|
| 前後對照 | 同一支攻擊腳本，打漏洞版被打穿、打防護版被擋下 |
| 可以重現 | 攻擊腳本和練習目標都在這個 repo，自己電腦上跑一次，結果一樣 |
| 持續有效 | 攻擊寫成中文規格（`specs/`），每次改程式 CI 都重打防護版，報表寫「N 種攻擊，全部擋下」 |

## 三塊

- **演練環境**：GitHub Codespaces 或自己電腦的 Docker，`docker compose up -d` 一鍵啟動（只綁 127.0.0.1）。每個單元有漏洞版和防護版。
- **GitHub 與 CI**：每次 PR 對防護版重打一遍、檢查安全規則，產出中文報表。CI 不碰漏洞版。
- **公開網站**（`site/`）：純靜態頁面，只放錄好的示範。repo 公開後再用 GitHub Pages 部署。

## 在雲端演練：GitHub Codespaces（推薦，不用在自己電腦裝 Docker）

### 怎麼開

1. 打開這個 repo 的 GitHub 頁面 → 綠色「Code」按鈕 → 「Codespaces」分頁 → 「Create codespace on main」。
2. 等它準備好（第一次約 3～5 分鐘，會自動裝好需要的工具），瀏覽器裡會出現編輯器和終端機。
3. 在終端機輸入：

```bash
docker compose up -d                                                           # 啟動練習目標（漏洞版 8001、防護版 8002）
uv run python -m app.units.u00_example.attack --target http://127.0.0.1:8001   # 打漏洞版：被打穿
uv run python -m app.units.u00_example.attack --target http://127.0.0.1:8002   # 打防護版：被擋下
docker compose down                                                            # 打完關掉練習目標
```

練習目標和攻擊腳本都在同一台 Codespace 裡，用 127.0.0.1 互連；練習目標的埠**不轉出**，外面連不到。
就算自己在「連接埠（PORTS）」分頁手動轉出，也一定要維持「Private（私人）」，**絕對不要改成 Public**：
漏洞版一公開，任何知道網址的人都能打。專案裡任何設定把埠改成公開，自動檢查都會擋下。

### 怎麼關機（重要：避免被計費）

- **用完就停止**：到 <https://github.com/codespaces>，在這台 Codespace 右邊點「…」→「Stop codespace」。
  只關掉瀏覽器分頁**不會**停止，它會一直跑到閒置逾時。
- **閒置會自動停止**：預設閒置 30 分鐘自動停止（可以在 GitHub 的 Settings → Codespaces → Default idle timeout 改成 5～240 分鐘，建議設短一點）。
- **不用了就刪除**：同一個「…」選單 →「Delete」。停止的 Codespace 還是會佔儲存空間；
  停止後放著不動 30 天會自動刪除（沒推上 GitHub 的修改也會一起不見）。

### 額度怎麼算

| | 免費帳號（GitHub Free） | GitHub Pro |
|---|---|---|
| 每月免費運算時數 | 120 小時 | 180 小時 |
| 每月免費儲存 | 15 GB-月 | 20 GB-月 |

- 運算時數要乘上機器的核心倍數：這個專案用 2 核心的機器，**用 1 小時算 2 小時**，所以免費帳號每月實際約可用 **60 小時**。
- 只有「開著」的時候算運算時數；停止後只算儲存。
- 沒有綁付款方式時，額度用完就不能再用，不會被扣款；有綁付款方式的話，超過的部分會收費（2 核心每小時 0.18 美元）。
- 每個人用自己的帳號開 Codespace，用的是自己的額度。

資料來源：GitHub 官方說明（[轉出連接埠](https://docs.github.com/en/codespaces/developing-in-a-codespace/forwarding-ports-in-your-codespace)、
[計費](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-codespaces/about-billing-for-github-codespaces)、
[閒置逾時](https://docs.github.com/en/codespaces/setting-your-user-preferences/setting-your-timeout-period-for-github-codespaces)、
[自動刪除](https://docs.github.com/en/codespaces/setting-your-user-preferences/configuring-automatic-deletion-of-your-codespaces)），2026-12-15 查證。

## 在自己電腦上跑

> 專案資料夾是中文名稱也沒關係：專案裡的 `.env` 已經設定好 `COMPOSE_BAKE=false`，docker compose 會自動讀，
> 不用多打指令。（沒有這個設定時，中文路徑會讓 `docker compose up --build` 失敗。）

需要 [uv](https://docs.astral.sh/uv/)；要一鍵啟動練習環境另外需要 Docker。

```powershell
uv run --group dev pytest                       # 全部規格（只打防護版）
uv run --group dev pytest local_only -v -s      # 前後對照：同一招，漏洞版被打穿、防護版擋下
uv run python -m app.safety.rules               # 安全規則
```

安全規則和開發流程寫在 [CLAUDE.md](CLAUDE.md)；題目清單和分階段計畫在 [docs/規劃.md](docs/規劃.md)。
