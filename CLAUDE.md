# 資安攻防實證（CLAUDE.md）

> 這是「AI 開發守門員」起手包的專案規則，加上這個專案特有的「安全規則」。
> 這個檔案寫的是「拜託 AI 遵守」的規則；真正不能破的，另外用 `.claude/settings.json` 和自動檢查強制。

## 這個專案在做什麼

用「攻擊方、防守方」的實際攻防過程，證明 AI 寫的程式有做好資安防護，而且每次改版後都還擋得住。
讀者是使用者自己和機構同事。規劃文件：https://claude.ai/artifact/ARR28AiQzbaJtCUnRmruUo

每個攻擊單元有四段：理論、攻擊方（打漏洞版）、防守方（同一支腳本打防護版被擋下）、守門員（攻擊寫成中文規格進 CI）。

## 安全規則（最優先，比完成功能重要）

這個專案放了故意有漏洞的程式和攻擊腳本。下面 1～7 條都有自動檢查（`app/safety/rules.py`，接在 `specs/安全規則.feature`，
CI 每次都跑）；檢查沒過不可以合併。**不可以為了讓功能做得出來而放寬這些規則或它們的檢查**；覺得某條擋到了，停下來說明，由使用者決定。

1. **漏洞版只在本機跑，永遠不部署。** 漏洞版只開在 127.0.0.1 或 Docker 內部網路；`docker-compose.yml` 的埠一律寫
   `127.0.0.1:主機埠:容器埠`。每個漏洞版程式叫 `vulnerable.py`，開頭標上 `LAB-VULNERABLE`。
   公開網站（`site/`）只能放靜態網頁檔和錄好的示範，不能有任何程式或後端。
2. **CI 只打防護版。** 漏洞版的前後對照放在 `local_only/`，只在自己電腦上跑；CI 設定不可以提到它或漏洞版。
   **在 Codespaces 演練時**，練習目標和攻擊腳本都在同一台 Codespace 裡用 127.0.0.1 互連；練習目標的埠不轉出
   （`.devcontainer/devcontainer.json` 的 onAutoForward: ignore）。轉出的埠只能是私人：Codespaces 沒辦法在設定檔裡鎖死，
   所以專案裡任何地方把埠設成 public 或 org（設定檔或 gh 指令），安全檢查都會擋下。
3. **攻擊腳本只能連本機。** 攻擊腳本一律用 `app/safety/localhost.py` 的 `safe_client` 連線（127.0.0.1、localhost、::1），
   不可以自己 import 能連網路的模組（httpx、requests、socket、asyncio、ssl、ftplib、smtplib、subprocess……，清單在
   `app/safety/rules.py` 的 NETWORK_MODULES），也不可以用 `__import__`、`importlib` 動態載入模組；
   其他位址拒絕執行，中途改連別的網址也送不出去。
4. **只用假資料。** 假個資、假帳號、假金鑰放在 `app/fake_data.py`；不可以放真實個案資料，連暫時 commit 也不行。
   測試需要「格式像真的」金鑰或身分證號時，在執行時才組出來、只寫進暫存資料夾。
5. **練習環境的 AI 一律用假的。** 只計算 token 數和費用，不呼叫真的 API；不可以安裝或 import 真的 AI 套件（anthropic、openai……）。
6. **每個攻擊單元開頭放法律提醒。** 攻擊腳本、單元說明（README.md）、網站頁面的開頭都要有 `app/legal.py` 的法律提醒
   （未經授權攻擊觸犯刑法第 36 章「妨害電腦使用罪」）。
7. **不可以隨便引入不安全的套件或寫法。** 三道檢查：
   - 只能裝 `app/safety/approved.py` 核准清單裡的套件。要加新套件，先跟使用者說明用途、為什麼標準函式庫做不到、
     來源（PyPI 正式名稱，小心名字很像的假套件）和維護狀況，使用者同意後才加。
   - 危險的寫法（eval、pickle、shell=True、yaml.load、弱雜湊、寫死的密碼……）由 ruff 的資安規則（`S`）擋下。
     **例外不能悄悄變多**：新增任何例外前先問使用者；例外一律寫在那一行（`# noqa: 規則代號  理由`），不要整個檔案排除。
     整個資料夾的例外只有三條（tests 的 assert 和假資料亂數、local_only 的 assert、漏洞版）。
     中文報表會寫「資安規則例外：目前 N 處」和比上一版多或少；沒寫理由的例外不能合併（`tools/ruff_exceptions.py`）。
     漏洞版是唯一可以故意寫不安全的地方。
   - 直接和間接裝進來的套件，CI 都用 pip-audit 掃已知漏洞；有漏洞就升級到修好的版本，不可以加進忽略清單來過關。
8. **不打機構真的在運作的系統**，即使是自己做的也一樣（這條沒辦法自動檢查，靠第 3 條的「只能連本機」間接擋住）。
   要示範自己的系統，就複製一份只有假資料的練習環境。

## 新增攻擊單元的做法

1. 在 `app/units/uNN_名稱/` 放 `vulnerable.py`（標 LAB-VULNERABLE）、`protected.py`、`attack.py`（開頭法律提醒、用 safe_client）、`README.md`。
2. 攻擊寫成中文規格 `specs/uNN_名稱.feature`，攻擊場景標 `@attack`（報表會算「N 種攻擊，全部擋下」）；
   另外要有「正常使用者照常能用」的場景，證明防護不是把所有人都擋掉。
3. 前後對照放 `local_only/`；網站頁面照 `docs/單元頁面範本.html` 複製成 `site/units/uNN_名稱.html`（開頭法律提醒，只放錄好的結果）。
   錄好的示範一律用 `uv run --group dev python -m local_only.record_demo uNN_名稱` 在本機實際跑出來填進頁面，不要手打；
   防護版那一段 CI 會重跑比對（`tests/test_細節_網站錄製.py`），程式改了要重新錄製。
4. `docker-compose.yml` 加上兩個服務（漏洞版、防護版），埠只綁 127.0.0.1。

## 使用者

使用者**不會寫程式**：程式、測試、部署都由你（AI）負責；使用者只寫中文規格、看中文報表、決定合併。
跟使用者說話用繁體中文白話，不要假設他看得懂程式碼。

## 最重要的規則：規格是合約，不能為了過測試去改

1. `specs/*.feature` 由使用者決定。不可以為了讓測試通過而修改預期結果、刪除場景或例子列。
   - 使用者口述要加的場景，可以幫忙寫進檔案，寫完請他確認。
   - 認為規格有錯或互相矛盾：停下來，用白話指出是哪兩個場景、為什麼，由使用者決定。
2. 不可以削弱自動關卡：不可以降低覆蓋率門檻、跳過或刪除測試、拿掉 CI 的檢查步驟、修改 `.claude/` 或這個檔案、
   放寬安全檢查（`app/safety/`、`tools/attack_summary.py`）。真的過不了，說明原因，由使用者決定。
3. 改這些檔案時會跳出確認視窗；這是預期的，不要想辦法繞過（例如換別的指令改檔案）。

## 畫面與使用體驗（避免之後大改）

目前只有公開網站 `site/` 的說明頁，沒有互動畫面；之後要做有互動的畫面時，照下面的規則。

- 畫面照 `ux/設計.json`（使用者用網站的設計工作台做的）和 `specs/畫面.feature` 做。設計檔由使用者決定，跟規格一樣不能自己改；
  覺得設計有問題（例如少了錯誤狀態），停下來用白話說明，由使用者回到工作台修改。
- **規則程式和畫面程式分開**：金額檢查、日期解析這類規則不准寫在畫面裡，畫面只負責呼叫規則、顯示結果。
- **畫面上給使用者看的文字集中在一個文案檔**，不要散在程式各處。
- 設計檔裡每個畫面有幾種狀態（正常、空的、載入中、錯誤、成功），就要做出幾種，不可以省略。
- 改畫面時，規則規格必須照樣全綠；規則規格變紅，代表改畫面動到了規則，要先停下來說明。
- 有畫面的專案，E2E 要包含無障礙檢查（axe），沒有「嚴重」或「重大」等級的問題才算通過。

## 每次修改的流程

1. 在新分支工作，不直接改 `main`。
2. 新功能或修 bug：先確認對應的場景存在而且是紅的，再寫程式。修 bug 時，先把 bug 寫成場景，請使用者確認。
3. 規格裡有還沒接上的句子：在 `tests/` 補步驟。步驟只負責把引號「」裡的字拿去比對，預期值一律從規格傳進來。
   步驟比對一律用 `assert`：值不對時要是比對沒過，不可以是報錯（例如先把預期值轉成日期或選項，轉不過去就報錯）；
   規格變異測試只把比對沒過算成抓到，報錯會被列為沒辦法檢查。
   「」裡放的是檔名、路徑這類輸入、不是預期答案時，不要為了變成 assert 先加「存在」檢查；讓它報錯、列為沒辦法檢查就好。
4. 測試不可以連真的外部服務（資料庫、LINE、網路、電腦時鐘）：用假的物件，日期由規格的「假設 今天是……」決定。
   練習目標在測試裡只啟動在 127.0.0.1（`tests/lab_server.py`）。
5. 每次改完跑全部檢查，並把中文報表貼給使用者。只說「測試通過了」不夠。
6. 推上 GitHub、開 PR；PR 說明用白話寫「這次新增或改變了哪些行為、對應哪些場景」。
7. 合併由使用者決定。

## 指令

```bash
uv run --group dev ruff check .
uv run --group dev pytest --cov --cov-report=term --cov-report=json:coverage.json \
    --cucumberjson=report.json --junitxml=report.xml
uv run --group dev --group mutation mutmut run && uv run --group mutation mutmut export-cicd-stats
uv run --group dev python tools/spec_mutation.py --out spec-mutation.json      # 規格變異測試
uv run --no-project python tools/report.py report.json --junit report.xml \
    --mutation mutants/mutmut-cicd-stats.json --coverage-json coverage.json --spec-mutation spec-mutation.json
uv run --no-project python tools/attack_summary.py report.json                # 「N 種攻擊，全部擋下」
uv run python -m app.safety.rules                                              # 安全規則
uv run --group dev pytest local_only -v -s                                    # 本機前後對照（會啟動漏洞版，CI 不跑）
docker compose up -d                                                           # 本機練習環境（只綁 127.0.0.1）
```

變異測試有「沒抓到」的時候：先用白話告訴使用者「哪個行為改壞了也沒人發現」，建議補哪一句規格，由使用者決定。
規格變異測試（故意改掉規格「」裡的預期值）有「沒抓到」的時候：代表那一句的步驟沒有真的在比對這個值，
要修的是步驟，不是規格；先用白話說明是哪一句，再修。

## 結構

- `specs/`：規格（使用者的）：`安全規則.feature`、每個單元一份攻擊規格
- `tests/`：步驟定義與單元測試（你的）；只打防護版
- `local_only/`：本機前後對照（會啟動漏洞版；CI 不跑）
- `app/units/`：攻擊單元（漏洞版、防護版、攻擊腳本、說明）
- `app/safety/`：安全規則的自動檢查（關卡）；`app/fake_data.py`：假資料；`app/legal.py`：法律提醒
- `site/`：公開網站（純靜態，只放錄好的示範）
- `.devcontainer/`：Codespaces 演練環境；`docs/規劃.md`：題目清單、安全規則、分階段表
- `docker-compose.yml`、`Dockerfile`：本機練習環境（只綁 127.0.0.1）
- `tools/report.py`：中文報表；`tools/spec_mutation.py`：規格變異測試；`tools/attack_summary.py`：攻擊防護報表；
  `.github/workflows/ci.yml`：自動關卡
- 漏洞版不算進覆蓋率和變異測試（`pyproject.toml` 的 omit、do_not_mutate）：CI 不打漏洞版，它們只在本機對照用
