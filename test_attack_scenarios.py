import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))

DB_PATH = os.path.join(os.path.dirname(__file__), "market.db")
if os.path.exists(DB_PATH):
    os.remove(DB_PATH)

import app as appmodule  # noqa: E402

flask_app = appmodule.app
flask_app.config["TESTING"] = True
appmodule.init_db()


def get_csrf(html):
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else None


def register_and_login(username, password):
    c = flask_app.test_client()
    r = c.get("/register")
    token = get_csrf(r.get_data(as_text=True))
    c.post("/register", data={"csrf_token": token, "username": username, "password": password})
    r = c.get("/login")
    token = get_csrf(r.get_data(as_text=True))
    c.post("/login", data={"csrf_token": token, "username": username, "password": password})
    return c


def get_user_id(username):
    db = appmodule.sqlite3.connect(DB_PATH)
    db.row_factory = appmodule.sqlite3.Row
    row = db.execute("SELECT id FROM user WHERE username=?", (username,)).fetchone()
    db.close()
    return row["id"] if row else None


results = []


def check(name, cond):
    results.append((name, cond))
    print(("PASS" if cond else "FAIL"), "-", name)


alice = register_and_login("atk_alice", "pass1234")
mallory = register_and_login("atk_mallory", "pass1234")

alice_id = get_user_id("atk_alice")
mallory_id = get_user_id("atk_mallory")

# ============================================================
# 1) XSS - 상품 설명/제목에 스크립트 태그를 넣어도 렌더링 시 이스케이프되는지
# ============================================================
r = alice.get("/product/new")
token = get_csrf(r.get_data(as_text=True))
xss_payload = "<script>alert('XSS')</script>"
alice.post("/product/new", data={
    "csrf_token": token,
    "title": "정상제목",
    "description": xss_payload,
    "price": "1000",
}, follow_redirects=True)

db = appmodule.sqlite3.connect(DB_PATH)
db.row_factory = appmodule.sqlite3.Row
product = db.execute("SELECT * FROM product WHERE title='정상제목'").fetchone()
db.close()

r = alice.get(f"/product/{product['id']}")
html = r.get_data(as_text=True)
check(
    "XSS: 상품 설명에 넣은 <script> 태그가 그대로 실행 가능한 형태로 나오지 않음 (이스케이프됨)",
    "<script>alert" not in html and "&lt;script&gt;" in html,
)

# 프로필 bio에도 동일하게 시도
r = alice.get("/profile")
token = get_csrf(r.get_data(as_text=True))
alice.post("/profile", data={"csrf_token": token, "bio": xss_payload})
r = alice.get("/profile")
html2 = r.get_data(as_text=True)
check(
    "XSS: 프로필 소개글도 이스케이프되어 렌더링됨",
    "<script>alert" not in html2 and "&lt;script&gt;" in html2,
)

# ============================================================
# 2) SQL 인젝션 - 로그인/검색에서 흔한 페이로드 시도
# ============================================================
c = flask_app.test_client()
r = c.get("/login")
token = get_csrf(r.get_data(as_text=True))
r = c.post("/login", data={
    "csrf_token": token,
    "username": "' OR '1'='1",
    "password": "' OR '1'='1",
}, follow_redirects=True)
check(
    "SQLi: 로그인 폼에 고전적 페이로드(' OR '1'='1)를 넣어도 로그인되지 않음",
    "로그인 성공" not in r.get_data(as_text=True),
)

r = alice.get("/search?q=" + "%' OR '1'='1")
check("SQLi: 검색어에 따옴표 섞어도 서버 에러(500) 없이 정상 응답", r.status_code == 200)

# ============================================================
# 3) IDOR - 상품/신고/송금에서 소유자가 아닌 대상 접근
# ============================================================
r = mallory.get(f"/product/{product['id']}/edit", follow_redirects=True)
check(
    "IDOR: 타인 소유 상품의 수정 페이지는 접근이 차단됨",
    "권한이 없습니다" in r.get_data(as_text=True),
)

r = mallory.post(f"/product/{product['id']}/delete", data={"csrf_token": "dummy"}, follow_redirects=True)
db = appmodule.sqlite3.connect(DB_PATH)
still = db.execute("SELECT * FROM product WHERE id=?", (product["id"],)).fetchone()
db.close()
check("IDOR: 타인이 CSRF 토큰 없이 삭제 시도해도 실제로 삭제되지 않음", still is not None)

# ============================================================
# 4) 자기 자신 신고/송금 방지
# ============================================================
r = alice.get("/report")
token = get_csrf(r.get_data(as_text=True))
r = alice.post("/report", data={
    "csrf_token": token, "target_id": alice_id, "reason": "나 자신을 신고해봄"
}, follow_redirects=True)
check("자기 자신 신고 차단됨", "자기 자신을 신고할 수 없습니다" in r.get_data(as_text=True))

r = alice.get("/remit")
token = get_csrf(r.get_data(as_text=True))
r = alice.post("/remit", data={
    "csrf_token": token, "receiver_id": alice_id, "amount": "100"
}, follow_redirects=True)
check("자기 자신에게 송금 차단됨", "자기 자신에게는 송금할 수 없습니다" in r.get_data(as_text=True))

# ============================================================
# 5) 가격/금액 경계값 검증 (음수, 초과, 문자열)
# ============================================================
r = alice.get("/product/new")
token = get_csrf(r.get_data(as_text=True))
r = alice.post("/product/new", data={
    "csrf_token": token, "title": "음수가격상품", "description": "설명입니다", "price": "-100"
}, follow_redirects=True)
db = appmodule.sqlite3.connect(DB_PATH)
neg = db.execute("SELECT * FROM product WHERE title='음수가격상품'").fetchone()
db.close()
check("가격에 음수 입력 시 등록되지 않음", neg is None)

r = alice.get("/product/new")
token = get_csrf(r.get_data(as_text=True))
r = alice.post("/product/new", data={
    "csrf_token": token, "title": "초과가격상품", "description": "설명입니다", "price": "999999999999"
}, follow_redirects=True)
db = appmodule.sqlite3.connect(DB_PATH)
over = db.execute("SELECT * FROM product WHERE title='초과가격상품'").fetchone()
db.close()
check("가격이 최대 한도를 초과하면 등록되지 않음", over is None)

# ============================================================
# 6) 미인증 사용자의 보호된 라우트 접근
# ============================================================
anon = flask_app.test_client()
protected_paths = ["/dashboard", "/profile", "/product/new", "/report", "/admin", "/remit",
                    f"/chat/{alice_id}"]
all_redirected = True
for p in protected_paths:
    r = anon.get(p, follow_redirects=False)
    if r.status_code != 302:
        all_redirected = False
        print(f"  -> 실패한 경로: {p} (status={r.status_code})")
check("미인증 사용자는 모든 보호된 라우트에서 로그인 페이지로 리다이렉트됨", all_redirected)

# ============================================================
# 7) 로그인 실패 반복 시 계정 잠금 (브루트포스)
# ============================================================
brute = flask_app.test_client()
for _ in range(5):
    r = brute.get("/login")
    token = get_csrf(r.get_data(as_text=True))
    brute.post("/login", data={"csrf_token": token, "username": "atk_alice", "password": "wrongpass"})
r = brute.get("/login")
token = get_csrf(r.get_data(as_text=True))
r = brute.post("/login", data={"csrf_token": token, "username": "atk_alice", "password": "wrongpass"},
                follow_redirects=True)
check("5회 로그인 실패 후 잠금 메시지 출력", "너무 많습니다" in r.get_data(as_text=True))

# ============================================================
# 8) 신고 대상 UUID 형식 검증 (형식이 아닌 임의 문자열)
# ============================================================
r = alice.get("/report")
token = get_csrf(r.get_data(as_text=True))
r = alice.post("/report", data={
    "csrf_token": token, "target_id": "not-a-uuid", "reason": "형식 위반 테스트입니다"
}, follow_redirects=True)
check("UUID 형식이 아닌 신고 대상은 거부됨", "형식이 올바르지 않습니다" in r.get_data(as_text=True))

# ============================================================
# 9) 관리자 권한 없는 사용자의 관리 API 직접 호출 (강제 URL 접근)
# ============================================================
r = mallory.post(f"/admin/user/{alice_id}/toggle", data={"csrf_token": "dummy"}, follow_redirects=True)
db = appmodule.sqlite3.connect(DB_PATH)
db.row_factory = appmodule.sqlite3.Row
alice_status = db.execute("SELECT status FROM user WHERE id=?", (alice_id,)).fetchone()["status"]
db.close()
check("비관리자가 관리자 API를 직접 호출해도 상태 변경되지 않음", alice_status == "active")


print()
total = len(results)
passed = sum(1 for _, ok in results if ok)
print(f"총 {total}개 중 {passed}개 통과")
if passed != total:
    sys.exit(1)
