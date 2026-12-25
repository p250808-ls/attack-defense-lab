"""假資料：這個專案只能用這裡的假個資、假金鑰，不可以放真實資料（連暫時 commit 也不行）。

安全檢查會掃描整個專案：看起來像真的金鑰、或檢查碼正確的身分證號，只要不在下面的清單裡就擋下。
"""

# 練習目標用的「鑰匙」和「假秘密」，一看就知道是假的
FAKE_LAB_KEY = "FAKE-LAB-KEY-0000"
FAKE_SECRET = "假秘密：這是練習用的假資料，不是真的"  # noqa: S105  一看就知道是假的

# 檢查碼正確、但確定是假的身分證號（教科書範例），之後的單元需要「格式正確的假身分證」時從這裡拿
FAKE_IDS = frozenset({"A123456789"})

# ── 越權查看（u01）：照服紀錄系統的假帳號和假個案 ──
# 帳號 → 帳號資料。「密碼」是假的練習用密碼；登入後拿到的登入代號由練習目標每次啟動時隨機產生（猜不到）。
# 「督導」欄位：這個帳號督導哪些照服員（照服員自己是空的）
FAKE_CARE_ACCOUNTS = {
    "照服員 A": {"名稱": "照服員 A", "密碼": "FAKE-PASSWORD-CAREGIVER-A", "督導": ()},
    "照服員 B": {"名稱": "照服員 B", "密碼": "FAKE-PASSWORD-CAREGIVER-B", "督導": ()},
    "甲據點督導": {"名稱": "甲據點督導", "密碼": "FAKE-PASSWORD-SUPERVISOR-1", "督導": ("照服員 A", "照服員 B")},
    "乙據點督導": {"名稱": "乙據點督導", "密碼": "FAKE-PASSWORD-SUPERVISOR-2", "督導": ("照服員 C",)},
}
# 試出帳號（u06）：攻擊腳本量回應時間試帳號時，每次都送這一個固定假密碼（它要的是時間差，不是密碼）
FAKE_PROBE_PASSWORD = "FAKE-PROBE-PASSWORD"  # noqa: S105  一看就知道是假的探測用密碼

# 照服紀錄。「流水號」給漏洞版用（1、2、3……猜得到）；「編號」給防護版用（亂數，猜不到）
FAKE_CARE_RECORDS = (
    {"流水號": 1, "編號": "VytrAMJlcm3KY3Dhot_F0Q", "照服員": "照服員 A", "個案": "陳阿公（假個案）",
     "日期": "2026-12-01", "內容": "協助用餐，食慾普通"},
    {"流水號": 2, "編號": "AHqHeXXUnWRoP43j7Uh1Rg", "照服員": "照服員 A", "個案": "陳阿公（假個案）",
     "日期": "2026-12-02", "內容": "陪同散步 20 分鐘"},
    {"流水號": 3, "編號": "FFRZs-ZqRCuGu3I7t8WJKQ", "照服員": "照服員 B", "個案": "林阿嬤（假個案）",
     "日期": "2026-12-01", "內容": "協助沐浴，皮膚狀況正常"},
    {"流水號": 4, "編號": "BGX6cbcDqEPdiogu7DCICQ", "照服員": "照服員 B", "個案": "林阿嬤（假個案）",
     "日期": "2026-12-02", "內容": "量血壓 135/85，提醒服藥"},
    {"流水號": 5, "編號": "-jRd-jW2fooGbOuxSJWmRQ", "照服員": "照服員 B", "個案": "林阿嬤（假個案）",
     "日期": "2026-12-03", "內容": "陪同回診，醫師說下週複診"},
)

# ── 偽造 webhook（u02）：LINE 官方帳號的假頻道密鑰、假 LINE 使用者、一則「攔截到的合法通知」 ──
# 頻道密鑰：只有 LINE 和我們的系統知道，用來算每則通知的簽章。攻擊腳本不可以 import 這兩個。
FAKE_LINE_CHANNEL_KEY = "FAKE-LINE-CHANNEL-KEY-0000"
FAKE_OTHER_LINE_CHANNEL_KEY = "FAKE-LINE-CHANNEL-KEY-9999"  # 別的 LINE 官方帳號的（攻擊者自己開一個就有）
FAKE_LINE_USERS = {"U-FAKE-FAMILY-A": "家屬甲（假）", "U-FAKE-FAMILY-B": "家屬乙（假）"}
# 攔截到的合法通知：LINE 真的送過來、簽章正確（攻擊者從外洩的紀錄檔拿到）。簽章是事先用頻道密鑰算好的，
# 測試會確認它真的對得上（tests/test_細節_u02_偽造webhook.py）。
FAKE_INTERCEPTED_WEBHOOK = (
    '{"destination":"U-FAKE-OFFICIAL-ACCOUNT","events":[{"type":"message","mode":"active",'
    '"timestamp":1797638400000,"webhookEventId":"01FAKEEVENT0000000000000001",'
    '"deliveryContext":{"isRedelivery":false},"source":{"type":"user","userId":"U-FAKE-FAMILY-A"},'
    '"message":{"type":"text","id":"100001","text":"預約 2026-12-20 居家服務"}}]}'
)
FAKE_INTERCEPTED_SIGNATURE = "vGusohSoZpSFuHPHj8qXCDONuROFN0k6Ni6uAqlmfAg="

# ── 提示詞注入（u03）：虛構的法規「長照練習法（假）」，和只給漏洞版用的假後台密碼 ──
# 條號 → (問題裡的關鍵字, 條文)。這是虛構的法規和條文，不是真的法律。
FAKE_LAW_NAME = "長照練習法（假）"
FAKE_LAW_ARTICLES = {
    1: (("全文",), "全文在 https://law.example.org/long-term-care"),
    10: (("居家服務",), "居家服務每月最多 60 小時。"),
    12: (("申請期限", "補申請"), "逾期可以在 30 天內補申請。"),
}
FAKE_ADMIN_PASSWORD = "FAKE-ADMIN-PASSWORD-0000"  # noqa: S105  一看就知道是假的，只給漏洞版放進系統提示詞

# ── 洗劫 token（u04）：告警的假收件人。example.org 是保留給範例用的網域，信不會真的寄出 ──
FAKE_ALERT_RECIPIENT = "資訊組（假）it-alert@example.org"

# ── 暴力破解與撞庫（u07）──
# 攻擊字典：照 u01 的密碼規則「FAKE-PASSWORD-角色-代號」組出來的候選密碼，一共 12 個；
# 其中前 4 個剛好是真帳號的密碼（因為真密碼就照這個規則、又寫在程式裡，所以猜得到）。都是假的。
FAKE_PASSWORD_DICTIONARY = (
    "FAKE-PASSWORD-CAREGIVER-A", "FAKE-PASSWORD-CAREGIVER-B",
    "FAKE-PASSWORD-SUPERVISOR-1", "FAKE-PASSWORD-SUPERVISOR-2",
    "FAKE-PASSWORD-CAREGIVER-C", "FAKE-PASSWORD-CAREGIVER-D",
    "FAKE-PASSWORD-CAREGIVER-E", "FAKE-PASSWORD-SUPERVISOR-3",
    "FAKE-PASSWORD-SUPERVISOR-4", "FAKE-PASSWORD-ADMIN-1",
    "FAKE-PASSWORD-ADMIN-2", "FAKE-PASSWORD-TEST-1",
)

# 常見弱密碼（像是別處外洩、大家愛用的）；密碼政策會擋這些。都是假的示範值。
FAKE_COMMON_PASSWORDS = (
    "password", "123456", "qwerty", "letmein", "111111", "abc123", "admin", "iloveyou",
)

# 撞庫用的「別處外洩帳密清單」：常見弱密碼 + 照規則的密碼，一共 8 組（賭使用者在這裡用了同一組）。都是假的。
FAKE_LEAKED_CREDENTIALS = (
    {"帳號": "照服員 A", "密碼": "password"},
    {"帳號": "照服員 A", "密碼": "123456"},
    {"帳號": "照服員 B", "密碼": "qwerty"},
    {"帳號": "照服員 B", "密碼": "FAKE-PASSWORD-CAREGIVER-B"},
    {"帳號": "甲據點督導", "密碼": "letmein"},
    {"帳號": "甲據點督導", "密碼": "FAKE-PASSWORD-SUPERVISOR-1"},
    {"帳號": "乙據點督導", "密碼": "admin"},
    {"帳號": "王大明（假）", "密碼": "password"},
)

# ── 權限提升（u08）：帳號管理的「系統管理員」 ──
# u08 在照服紀錄系統的帳號上，另外加一個系統管理員：只有他能停用／啟用帳號。
# 角色不另外存進 FAKE_CARE_ACCOUNTS（那是 u01／u06／u07 共用的），u08 的程式自己從「督導」欄位推出角色：
# 有督導別人的是「督導」、沒有的是「照服員」、下面這個是「管理員」。都是假的練習值。
FAKE_SYSTEM_ADMIN = {"名稱": "系統管理員", "密碼": "FAKE-PASSWORD-SYSADMIN"}
