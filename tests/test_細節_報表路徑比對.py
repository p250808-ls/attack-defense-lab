"""單元測試：tools/report.py 比對「規格變異測試有沒有看到這份規格」時，路徑用正斜線或反斜線都要算同一份。

Windows 的測試報表（report.json）uri 是反斜線，規格變異測試（spec-mutation.json）features 是正斜線。
以前兩邊直接比字串，在 Windows 會把每一份規格都誤判成「沒看到」，真的問題反而被蓋掉。
"""
from tools.report import unseen_features


def test_反斜線的_uri_和正斜線的規格算同一份():
    # 測試報表是 Windows 反斜線，規格變異測試是正斜線 → 應該算「有看到」，不列為漏掉
    uris = ["specs\\u05_時間差猜簽章.feature", "specs\\安全規則.feature"]
    seen = ["specs/u05_時間差猜簽章.feature", "specs/安全規則.feature"]
    assert unseen_features(uris, seen) == []


def test_正斜線兩邊一致也算同一份():
    assert unseen_features(["specs/u01_越權查看.feature"], ["specs/u01_越權查看.feature"]) == []


def test_真的沒看到的規格會被列出來():
    # 這一份測試有跑到、規格變異測試沒看到 → 要被列出來（原本的檢查不能被放寬）
    uris = ["specs\\u05_時間差猜簽章.feature", "specs\\u06_沒接上的新題.feature"]
    seen = ["specs/u05_時間差猜簽章.feature"]
    assert unseen_features(uris, seen) == ["specs\\u06_沒接上的新題.feature"]
