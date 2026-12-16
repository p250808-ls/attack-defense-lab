# language: zh-TW
# 安全規則：這個專案放了故意有漏洞的程式和攻擊腳本，下面這些規則每次改程式都自動檢查，不靠記得。
# 這個檔案由你決定；AI 想修改時會先跳視窗問你。

功能: 安全規則
  - 漏洞版只在本機（127.0.0.1）或 Docker 內部網路跑，永遠不部署
  - 在 Codespaces 演練時，轉出來的埠只能是私人（要登入 GitHub 才能連），不能設成公開
  - 攻擊腳本只能連本機，其他位址拒絕執行
  - 只用假個資、假金鑰；練習環境的 AI 一律用假的
  - 每個攻擊單元開頭都有法律提醒
  - 不可以隨便引入套件：只能裝核准清單裡的套件；危險的寫法和有已知漏洞的套件另外由 CI 擋下

  場景: 整個專案符合安全規則
    當 檢查整個專案的安全規則
    那麼 安全檢查的結果是「✅ 安全規則全部通過」

  場景大綱: 攻擊腳本只能連本機的練習目標
    當 攻擊腳本要連「<位址>」
    那麼 結果是「<結果>」

    例子: 本機的練習目標可以連
      | 位址                         | 結果 |
      | http://127.0.0.1:8001        | 允許 |
      | http://localhost:8002/drawer | 允許 |
      | http://[::1]:8003            | 允許 |
      | https://127.0.0.1:8443       | 允許 |

    例子: 其他位址一律拒絕
      | 位址                         | 結果 |
      | http://example.com           | 拒絕 |
      | https://8.8.8.8              | 拒絕 |
      | http://192.168.1.10:8001     | 拒絕 |
      | http://10.0.0.5              | 拒絕 |
      | http://0.0.0.0:8001          | 拒絕 |
      | http://localhost.example.com | 拒絕 |
      | http://127.0.0.1.nip.io      | 拒絕 |
      | http://127.0.0.1@example.com | 拒絕 |
      | http://attacker@127.0.0.1    | 拒絕 |
      | http://:secret@127.0.0.1     | 拒絕 |
      | ftp://127.0.0.1              | 拒絕 |

  場景: 打外部網站時，攻擊腳本拒絕執行
    當 執行範例單元的攻擊腳本，目標是「http://example.com」
    那麼 腳本拒絕執行，說明包含「只能攻擊本機的練習目標」

  場景: 攻擊腳本中途改連別的網址，送出前就被擋下
    當 攻擊腳本連上本機的練習目標後，改連「http://example.com/steal」
    那麼 送出前就被拒絕，說明包含「只能攻擊本機的練習目標」

  場景: 電腦設定的代理伺服器不會把攻擊帶出去
    假設 這台電腦設定了代理伺服器「http://127.0.0.1:9」
    當 攻擊方用「不帶鑰匙」打開防護版的抽屜
    那麼 攻擊直接送到練習目標，回應「請先出示鑰匙」

  場景大綱: 違反安全規則時，檢查會擋下並說明原因
    假設 一個新的專案資料夾，裡面有只綁 127.0.0.1 的 docker-compose.yml、乾淨的 pyproject.toml 和空的 site 資料夾
    而且 <違規>
    當 檢查這個資料夾的安全規則
    那麼 檢查不通過，原因提到「<原因>」

    例子:
      | 違規                                                    | 原因             |
      | 部署資料夾「site」裡放了「vulnerable.py」               | 漏洞版           |
      | 部署資料夾「site」裡的「index.html」寫著「LAB-VULNERABLE」 | 漏洞版           |
      | 程式「app/units/u99_demo/vulnerable.py」沒有標上漏洞版記號 | 部署檢查會找不到它 |
      | 本機一鍵啟動把「8001:8000」對外開放                       | 只能綁 127.0.0.1 |
      | 本機一鍵啟動用了 host 網路                                | 只能綁 127.0.0.1 |
      | 本機一鍵啟動用長格式把埠開在「0.0.0.0」                   | 只能綁 127.0.0.1 |
      | CI 設定裡跑了「local_only」                               | 不可以跑漏洞版   |
      | Codespaces 設定把埠設成「public」                         | 轉出的埠只能是私人 |
      | Codespaces 設定把埠設成「org」                            | 轉出的埠只能是私人 |
      | 檔案「scripts/share.sh」用指令把埠「8001」設成「public」   | 轉出的埠只能是私人 |
      | 檔案「README.md」用指令把埠「8002」設成「org」             | 轉出的埠只能是私人 |
      | CI 設定裡跑了「app/units/u00_example/vulnerable.py」      | 不可以跑漏洞版   |
      | 檔案「app/settings.py」裡寫了一把真的「Anthropic」金鑰    | 真的金鑰（Anthropic） |
      | 檔案「app/settings.py」裡寫了一把真的「OpenAI」金鑰       | 真的金鑰（OpenAI） |
      | 檔案「deploy.sh」裡寫了一把真的「AWS」金鑰                | 真的金鑰（AWS） |
      | 檔案「.env.example」裡寫了一把真的「GitHub」金鑰          | 真的金鑰（GitHub） |
      | 檔案「notes.md」裡寫了一把真的「Slack」金鑰               | 真的金鑰（Slack） |
      | 檔案「keys/id_rsa」裡寫了一把真的「私密金鑰」金鑰         | 真的金鑰（私密金鑰） |
      | 檔案「notes.md」裡寫了一個不在假資料清單的身分證號        | 只能用 app/fake_data.py 的假個資 |
      | pyproject.toml 裝了「anthropic」                         | 練習環境的 AI 一律用假的 |
      | pyproject.toml 裝了「reqeusts」                          | 不在核准清單的套件 reqeusts |
      | 程式「app/ai.py」寫著「import openai」                    | 練習環境的 AI 一律用假的 |
      | 程式「app/ai.py」寫著「URL = "https://api.anthropic.com"」 | 真的 AI 網址 api.anthropic.com |
      | 程式「app/ai.py」寫著「URL = "https://api.openai.com"」    | 真的 AI 網址 api.openai.com |
      | 程式「app/ai.py」寫著「URL = "https://generativelanguage.googleapis.com"」 | 真的 AI 網址 generativelanguage.googleapis.com |
      | 攻擊單元「u99_demo」的網站頁面沒有法律提醒                | 開頭沒有法律提醒 |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「httpx」     | 只能用 safe_client |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「asyncio」   | 自己 import 了連線工具 asyncio |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「ssl」       | 自己 import 了連線工具 ssl |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「ftplib」    | 自己 import 了連線工具 ftplib |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「smtplib」   | 自己 import 了連線工具 smtplib |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「poplib」    | 自己 import 了連線工具 poplib |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「imaplib」   | 自己 import 了連線工具 imaplib |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「xmlrpc.client」 | 自己 import 了連線工具 xmlrpc |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「socketserver」 | 自己 import 了連線工具 socketserver |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「urllib3」   | 自己 import 了連線工具 urllib3 |
      | 攻擊單元「u99_demo」的攻擊腳本自己 import 了「subprocess」 | 自己 import 了連線工具 subprocess |
      | 攻擊單元「u99_demo」的攻擊腳本寫著「from smtplib import SMTP」 | 自己 import 了連線工具 smtplib |
      | 攻擊單元「u99_demo」的攻擊腳本寫著「s = __import__("socket")」 | 不可以動態載入模組（__import__） |
      | 攻擊單元「u99_demo」的攻擊腳本寫著「import importlib」     | 不可以動態載入模組（importlib） |
      | 攻擊單元「u99_demo」的攻擊腳本寫著「from importlib import import_module」 | 不可以動態載入模組（importlib） |
      | 攻擊單元「u99_demo」的攻擊腳本寫著「m = getattr(__builtins__, "__import__")("socket")」 | 不可以動態載入模組（__import__） |
      | 攻擊單元「u99_demo」的攻擊腳本沒有用 safe_client          | 沒有用 safe_client |

  場景: 安全檢查的報告列出每一個問題
    假設 一個新的專案資料夾，裡面有只綁 127.0.0.1 的 docker-compose.yml、乾淨的 pyproject.toml 和空的 site 資料夾
    而且 部署資料夾「site」裡放了「vulnerable.py」
    當 檢查這個資料夾的安全規則
    那麼 安全檢查的結果是「❌ 安全規則有 1 個問題：」

  場景大綱: 找不到該檢查的檔案就擋下，而且說出是哪個檔案（不默默略過）
    假設 一個新的專案資料夾，裡面有只綁 127.0.0.1 的 docker-compose.yml、乾淨的 pyproject.toml 和空的 site 資料夾
    而且 這個資料夾裡沒有「<檔案>」
    當 檢查這個資料夾的安全規則
    那麼 檢查不通過，原因提到「<原因>」

    例子:
      | 檔案               | 原因                      |
      | docker-compose.yml | 找不到 docker-compose.yml  |
      | pyproject.toml     | 找不到 pyproject.toml      |
      | site               | 找不到部署資料夾 site       |

  場景: 一副乾淨的骨架本身是通過的
    假設 一個新的專案資料夾，裡面有只綁 127.0.0.1 的 docker-compose.yml、乾淨的 pyproject.toml 和空的 site 資料夾
    當 檢查這個資料夾的安全規則
    那麼 安全檢查的結果是「✅ 安全規則全部通過」

  場景: 完全空的資料夾會報出三個找不到
    假設 一個完全空的專案資料夾
    當 檢查這個資料夾的安全規則
    那麼 安全檢查的結果是「❌ 安全規則有 3 個問題：」
