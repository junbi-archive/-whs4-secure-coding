import os
import re
import sys
import time
import uuid
import sqlite3
from datetime import timedelta
from collections import defaultdict, deque

from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from flask_socketio import SocketIO, send, emit, join_room, disconnect
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from werkzeug.security import generate_password_hash, check_password_hash

# ------------------------------------------------------------------
# 앱 / 보안 기본 설정
# ------------------------------------------------------------------
app = Flask(__name__)

SECRET_KEY_PATH = os.path.join(os.path.dirname(__file__), ".secret_key")


def _load_or_create_secret_key():
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if os.path.exists(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH, "r") as f:
            return f.read().strip()
    new_key = os.urandom(32).hex()
    with open(SECRET_KEY_PATH, "w") as f:
        f.write(new_key)
    return new_key


app.config["SECRET_KEY"] = _load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_ENV") == "production"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

DATABASE = "market.db"

# 배포 환경(ngrok 등)에서 다른 도메인을 쓸 경우, 콤마로 구분해서
# SOCKETIO_ALLOWED_ORIGINS 환경변수로 지정. 기본값은 로컬 개발 주소만 허용.
SOCKETIO_ALLOWED_ORIGINS = os.environ.get(
    "SOCKETIO_ALLOWED_ORIGINS",
    "http://127.0.0.1:5000,http://localhost:5000",
).split(",")

socketio = SocketIO(app, cors_allowed_origins=SOCKETIO_ALLOWED_ORIGINS)
csrf = CSRFProtect(app)


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    return render_template("error.html", message="요청이 만료되었거나 위조된 요청입니다. 다시 시도해주세요."), 400


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss:;"
    )
    return response


# ------------------------------------------------------------------
# 입력 검증 상수/유틸
# ------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,20}$")
PASSWORD_RE = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,128}$"
)

MAX_TITLE_LEN = 100
MAX_DESCRIPTION_LEN = 1000
MAX_BIO_LEN = 500
MIN_REASON_LEN = 5
MAX_REASON_LEN = 500
MAX_PRICE = 100_000_000
MAX_CHAT_LEN = 500
MAX_SEARCH_LEN = 100

REPORT_THRESHOLD = 3          # 이 횟수 이상 신고 누적 시 자동 제재
INITIAL_BALANCE = 100_000     # 회원가입 시 지급되는 가상 포인트
MAX_REMIT_AMOUNT = 10_000_000


def is_valid_username(username):
    return bool(username) and bool(USERNAME_RE.match(username))


def is_valid_password(password):
    return bool(password) and bool(PASSWORD_RE.match(password))


PRICE_RE = re.compile(r"^\d+$")
AMOUNT_RE = re.compile(r"^\d+$")


def is_valid_price(price_str):
    """상품 가격은 소수점 없는 정수(원 단위)만 허용한다."""
    if price_str is None:
        return None
    price_str = price_str.strip()
    if not PRICE_RE.match(price_str):
        return None
    price = int(price_str)
    if price < 0 or price > MAX_PRICE:
        return None
    return price


def is_valid_amount(amount_str):
    """송금액은 소수점 없는 정수(원 단위)만 허용한다."""
    if amount_str is None:
        return None
    amount_str = amount_str.strip()
    if not AMOUNT_RE.match(amount_str):
        return None
    amount = int(amount_str)
    if amount <= 0 or amount > MAX_REMIT_AMOUNT:
        return None
    return amount


def is_valid_uuid(value):
    try:
        uuid.UUID(value)
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def private_room_name(user_id_a, user_id_b):
    """두 사용자 id를 정렬해서 항상 동일한 room 이름을 생성 (순서 무관)."""
    return "priv_" + "_".join(sorted([user_id_a, user_id_b]))


# ------------------------------------------------------------------
# 로그인 실패 제한
# ------------------------------------------------------------------
LOGIN_ATTEMPT_LIMIT = 5
LOGIN_LOCKOUT_SECONDS = 5 * 60
_login_attempts = {}


def _is_locked_out(username):
    info = _login_attempts.get(username)
    if not info:
        return False
    return info["locked_until"] > time.time()


def _register_login_failure(username):
    info = _login_attempts.setdefault(username, {"count": 0, "locked_until": 0})
    info["count"] += 1
    if info["count"] >= LOGIN_ATTEMPT_LIMIT:
        info["locked_until"] = time.time() + LOGIN_LOCKOUT_SECONDS
        info["count"] = 0


def _reset_login_attempts(username):
    _login_attempts.pop(username, None)


# ------------------------------------------------------------------
# 채팅 Rate Limiting (전체채팅/1:1채팅 공용)
# ------------------------------------------------------------------
CHAT_RATE_LIMIT = 5
CHAT_RATE_WINDOW = 10
_chat_history_rl = defaultdict(lambda: deque(maxlen=CHAT_RATE_LIMIT))


def _chat_rate_limited(user_id):
    now = time.time()
    dq = _chat_history_rl[user_id]
    while dq and now - dq[0] > CHAT_RATE_WINDOW:
        dq.popleft()
    if len(dq) >= CHAT_RATE_LIMIT:
        return True
    dq.append(now)
    return False


# ------------------------------------------------------------------
# 데이터베이스
# ------------------------------------------------------------------
def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS user (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                bio TEXT,
                role TEXT NOT NULL DEFAULT 'user',
                status TEXT NOT NULL DEFAULT 'active',
                balance INTEGER NOT NULL DEFAULT 0
            )
        """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS product (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                price INTEGER NOT NULL,
                seller_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active'
            )
        """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS report (
                id TEXT PRIMARY KEY,
                reporter_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                target_type TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_message (
                id TEXT PRIMARY KEY,
                room TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS remittance (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                amount INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """
        )
        db.commit()


def create_admin_cli(username):
    """CLI 전용: 특정 사용자를 관리자(role='admin')로 승격.
    사용법: python app.py create-admin <username>
    """
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id FROM user WHERE username = ?", (username,))
        row = cursor.fetchone()
        if row is None:
            print(f"[오류] '{username}' 사용자를 찾을 수 없습니다. 먼저 회원가입을 해주세요.")
            return
        cursor.execute("UPDATE user SET role = 'admin' WHERE username = ?", (username,))
        db.commit()
        print(f"[완료] '{username}' 님을 관리자로 지정했습니다.")


# ------------------------------------------------------------------
# 인증/인가 헬퍼
# ------------------------------------------------------------------
def current_user():
    if "user_id" not in session:
        return None
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM user WHERE id = ?", (session["user_id"],))
    return cursor.fetchone()


def require_login():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return None


def require_admin():
    user = current_user()
    if user is None or user["role"] != "admin":
        flash("관리자만 접근할 수 있습니다.")
        return redirect(url_for("dashboard"))
    return None


@app.context_processor
def inject_nav_user():
    # 템플릿(base.html)에서 관리자 메뉴 노출 여부 등에 사용
    return {"nav_user": current_user()}


# ------------------------------------------------------------------
# 기본 라우트
# ------------------------------------------------------------------
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not is_valid_username(username):
            flash("사용자명은 3~20자의 영문, 숫자, _, - 만 사용할 수 있습니다.")
            return redirect(url_for("register"))
        if not is_valid_password(password):
            flash("비밀번호는 8자 이상이며 대문자, 소문자, 숫자, 특수문자를 각각 1개 이상 포함해야 합니다.")
            return redirect(url_for("register"))

        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT * FROM user WHERE username = ?", (username,))
        if cursor.fetchone() is not None:
            flash("이미 존재하는 사용자명입니다.")
            return redirect(url_for("register"))

        user_id = str(uuid.uuid4())
        password_hash = generate_password_hash(password)
        cursor.execute(
            "INSERT INTO user (id, username, password, bio, role, status, balance) "
            "VALUES (?, ?, ?, ?, 'user', 'active', ?)",
            (user_id, username, password_hash, "", INITIAL_BALANCE),
        )
        db.commit()
        flash("회원가입이 완료되었습니다. 로그인 해주세요.")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if _is_locked_out(username):
            flash("로그인 시도가 너무 많습니다. 잠시 후 다시 시도해주세요.")
            return redirect(url_for("login"))

        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT * FROM user WHERE username = ?", (username,))
        user = cursor.fetchone()

        if user and check_password_hash(user["password"], password):
            if user["status"] == "suspended":
                flash("신고 누적으로 휴면 처리된 계정입니다. 관리자에게 문의해주세요.")
                return redirect(url_for("login"))
            _reset_login_attempts(username)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            flash("로그인 성공!")
            return redirect(url_for("dashboard"))
        else:
            _register_login_failure(username)
            flash("아이디 또는 비밀번호가 올바르지 않습니다.")
            return redirect(url_for("login"))
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("로그아웃되었습니다.")
    return redirect(url_for("index"))


@app.route("/dashboard")
def dashboard():
    guard = require_login()
    if guard:
        return guard
    user = current_user()
    if user is None:
        session.clear()
        return redirect(url_for("login"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE status = 'active' ORDER BY rowid DESC")
    all_products = cursor.fetchall()
    cursor.execute(
        "SELECT * FROM chat_message WHERE room = 'global' ORDER BY created_at DESC LIMIT 50"
    )
    history = list(reversed(cursor.fetchall()))
    return render_template("dashboard.html", products=all_products, user=user, history=history)


@app.route("/search")
def search():
    guard = require_login()
    if guard:
        return guard
    query = request.args.get("q", "").strip()
    if len(query) > MAX_SEARCH_LEN:
        query = query[:MAX_SEARCH_LEN]
    db = get_db()
    cursor = db.cursor()
    if query:
        like_pattern = f"%{query}%"
        cursor.execute(
            "SELECT * FROM product WHERE status = 'active' "
            "AND (title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\') "
            "ORDER BY rowid DESC",
            (like_pattern, like_pattern),
        )
    else:
        cursor.execute("SELECT * FROM product WHERE status = 'active' ORDER BY rowid DESC")
    results = cursor.fetchall()
    return render_template("search.html", products=results, query=query)


@app.route("/profile", methods=["GET", "POST"])
def profile():
    guard = require_login()
    if guard:
        return guard
    db = get_db()
    cursor = db.cursor()
    if request.method == "POST":
        form_type = request.form.get("form_type", "bio")

        if form_type == "password":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            new_password_confirm = request.form.get("new_password_confirm", "")

            user = current_user()
            if user is None or not check_password_hash(user["password"], current_password):
                flash("현재 비밀번호가 올바르지 않습니다.")
                return redirect(url_for("profile"))
            if not is_valid_password(new_password):
                flash("새 비밀번호는 8자 이상이며 대문자, 소문자, 숫자, 특수문자를 각각 1개 이상 포함해야 합니다.")
                return redirect(url_for("profile"))
            if new_password != new_password_confirm:
                flash("새 비밀번호와 확인이 일치하지 않습니다.")
                return redirect(url_for("profile"))
            if check_password_hash(user["password"], new_password):
                flash("기존 비밀번호와 다른 비밀번호를 사용해주세요.")
                return redirect(url_for("profile"))

            new_hash = generate_password_hash(new_password)
            cursor.execute(
                "UPDATE user SET password = ? WHERE id = ?",
                (new_hash, session["user_id"]),
            )
            db.commit()
            flash("비밀번호가 변경되었습니다.")
            return redirect(url_for("profile"))

        bio = request.form.get("bio", "")
        if len(bio) > MAX_BIO_LEN:
            flash(f"소개글은 {MAX_BIO_LEN}자를 넘을 수 없습니다.")
            return redirect(url_for("profile"))
        cursor.execute("UPDATE user SET bio = ? WHERE id = ?", (bio, session["user_id"]))
        db.commit()
        flash("프로필이 업데이트되었습니다.")
        return redirect(url_for("profile"))
    user = current_user()
    return render_template("profile.html", user=user)


@app.route("/user/<user_id>")
def user_profile(user_id):
    guard = require_login()
    if guard:
        return guard
    if not is_valid_uuid(user_id):
        flash("사용자를 찾을 수 없습니다.")
        return redirect(url_for("dashboard"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM user WHERE id = ?", (user_id,))
    target = cursor.fetchone()
    if target is None:
        flash("사용자를 찾을 수 없습니다.")
        return redirect(url_for("dashboard"))
    return render_template("user_profile.html", target=target, me=current_user())


# ------------------------------------------------------------------
# 상품
# ------------------------------------------------------------------
@app.route("/product/new", methods=["GET", "POST"])
def new_product():
    guard = require_login()
    if guard:
        return guard
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        price_raw = request.form.get("price", "")

        if not title or len(title) > MAX_TITLE_LEN:
            flash(f"상품 제목은 1~{MAX_TITLE_LEN}자여야 합니다.")
            return redirect(url_for("new_product"))
        if not description or len(description) > MAX_DESCRIPTION_LEN:
            flash(f"상품 설명은 1~{MAX_DESCRIPTION_LEN}자여야 합니다.")
            return redirect(url_for("new_product"))
        price = is_valid_price(price_raw)
        if price is None:
            flash(f"가격은 0 이상 {MAX_PRICE:,} 이하의 숫자여야 합니다.")
            return redirect(url_for("new_product"))

        db = get_db()
        cursor = db.cursor()
        product_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO product (id, title, description, price, seller_id, status) "
            "VALUES (?, ?, ?, ?, ?, 'active')",
            (product_id, title, description, price, session["user_id"]),
        )
        db.commit()
        flash("상품이 등록되었습니다.")
        return redirect(url_for("dashboard"))
    return render_template("new_product.html")


def _get_owned_product_or_none(product_id, user_id):
    if not is_valid_uuid(product_id):
        return None
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()
    if product is None or product["seller_id"] != user_id:
        return None
    return product


@app.route("/product/<product_id>")
def view_product(product_id):
    if not is_valid_uuid(product_id):
        flash("상품을 찾을 수 없습니다.")
        return redirect(url_for("dashboard"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()
    if not product:
        flash("상품을 찾을 수 없습니다.")
        return redirect(url_for("dashboard"))
    me = current_user()
    if product["status"] != "active":
        if not me or (me["id"] != product["seller_id"] and me["role"] != "admin"):
            flash("상품을 찾을 수 없습니다.")
            return redirect(url_for("dashboard"))
    cursor.execute("SELECT * FROM user WHERE id = ?", (product["seller_id"],))
    seller = cursor.fetchone()
    is_owner = bool(me and me["id"] == product["seller_id"])
    return render_template("view_product.html", product=product, seller=seller, is_owner=is_owner, me=me)


@app.route("/product/<product_id>/edit", methods=["GET", "POST"])
def edit_product(product_id):
    guard = require_login()
    if guard:
        return guard
    product = _get_owned_product_or_none(product_id, session["user_id"])
    if product is None:
        flash("해당 상품을 수정할 권한이 없습니다.")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        price_raw = request.form.get("price", "")

        if not title or len(title) > MAX_TITLE_LEN:
            flash(f"상품 제목은 1~{MAX_TITLE_LEN}자여야 합니다.")
            return redirect(url_for("edit_product", product_id=product_id))
        if not description or len(description) > MAX_DESCRIPTION_LEN:
            flash(f"상품 설명은 1~{MAX_DESCRIPTION_LEN}자여야 합니다.")
            return redirect(url_for("edit_product", product_id=product_id))
        price = is_valid_price(price_raw)
        if price is None:
            flash(f"가격은 0 이상 {MAX_PRICE:,} 이하의 숫자여야 합니다.")
            return redirect(url_for("edit_product", product_id=product_id))

        db = get_db()
        cursor = db.cursor()
        cursor.execute(
            "UPDATE product SET title = ?, description = ?, price = ? "
            "WHERE id = ? AND seller_id = ?",
            (title, description, price, product_id, session["user_id"]),
        )
        db.commit()
        flash("상품 정보가 수정되었습니다.")
        return redirect(url_for("view_product", product_id=product_id))
    return render_template("edit_product.html", product=product)


@app.route("/product/<product_id>/delete", methods=["POST"])
def delete_product(product_id):
    guard = require_login()
    if guard:
        return guard
    product = _get_owned_product_or_none(product_id, session["user_id"])
    if product is None:
        flash("해당 상품을 삭제할 권한이 없습니다.")
        return redirect(url_for("dashboard"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "DELETE FROM product WHERE id = ? AND seller_id = ?",
        (product_id, session["user_id"]),
    )
    db.commit()
    flash("상품이 삭제되었습니다.")
    return redirect(url_for("dashboard"))


# ------------------------------------------------------------------
# 신고
# ------------------------------------------------------------------
def _apply_auto_sanction_if_needed(db, target_id, target_type):
    cursor = db.cursor()
    cursor.execute(
        "SELECT COUNT(DISTINCT reporter_id) as cnt FROM report WHERE target_id = ?",
        (target_id,),
    )
    distinct_reporters = cursor.fetchone()["cnt"]
    if distinct_reporters < REPORT_THRESHOLD:
        return
    if target_type == "product":
        cursor.execute("UPDATE product SET status = 'blocked' WHERE id = ?", (target_id,))
    elif target_type == "user":
        cursor.execute("UPDATE user SET status = 'suspended' WHERE id = ?", (target_id,))
    db.commit()


@app.route("/report", methods=["GET", "POST"])
def report():
    guard = require_login()
    if guard:
        return guard
    if request.method == "POST":
        target_id = request.form.get("target_id", "").strip()
        reason = request.form.get("reason", "").strip()

        if not is_valid_uuid(target_id):
            flash("신고 대상 ID 형식이 올바르지 않습니다.")
            return redirect(url_for("report"))
        if len(reason) < MIN_REASON_LEN or len(reason) > MAX_REASON_LEN:
            flash(f"신고 사유는 {MIN_REASON_LEN}~{MAX_REASON_LEN}자로 작성해주세요.")
            return redirect(url_for("report"))

        db = get_db()
        cursor = db.cursor()

        cursor.execute("SELECT id FROM user WHERE id = ?", (target_id,))
        target_user = cursor.fetchone()
        cursor.execute("SELECT id FROM product WHERE id = ?", (target_id,))
        target_product = cursor.fetchone()
        if not target_user and not target_product:
            flash("존재하지 않는 신고 대상입니다.")
            return redirect(url_for("report"))
        target_type = "user" if target_user else "product"

        if target_type == "user" and target_id == session["user_id"]:
            flash("자기 자신을 신고할 수 없습니다.")
            return redirect(url_for("report"))

        cursor.execute(
            "SELECT COUNT(*) as cnt FROM report WHERE reporter_id = ? AND target_id = ?",
            (session["user_id"], target_id),
        )
        if cursor.fetchone()["cnt"] >= 1:
            flash("이미 해당 대상에 대해 신고를 접수하셨습니다.")
            return redirect(url_for("report"))

        report_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO report (id, reporter_id, target_id, target_type, reason, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (report_id, session["user_id"], target_id, target_type, reason,
             time.strftime("%Y-%m-%d %H:%M:%S")),
        )
        db.commit()
        _apply_auto_sanction_if_needed(db, target_id, target_type)
        flash("신고가 접수되었습니다.")
        return redirect(url_for("dashboard"))
    prefill_target = request.args.get("target_id", "")
    return render_template("report.html", prefill_target=prefill_target)


# ------------------------------------------------------------------
# 관리자
# ------------------------------------------------------------------
@app.route("/admin")
def admin_dashboard():
    guard = require_login()
    if guard:
        return guard
    guard = require_admin()
    if guard:
        return guard
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM user ORDER BY rowid DESC")
    users = cursor.fetchall()
    cursor.execute("SELECT * FROM product ORDER BY rowid DESC")
    products = cursor.fetchall()
    cursor.execute("SELECT * FROM report ORDER BY created_at DESC")
    reports = cursor.fetchall()
    return render_template("admin.html", users=users, products=products, reports=reports)


@app.route("/admin/user/<user_id>/toggle", methods=["POST"])
def admin_toggle_user(user_id):
    guard = require_login()
    if guard:
        return guard
    guard = require_admin()
    if guard:
        return guard
    if not is_valid_uuid(user_id):
        flash("잘못된 요청입니다.")
        return redirect(url_for("admin_dashboard"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT status FROM user WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if row is None:
        flash("사용자를 찾을 수 없습니다.")
        return redirect(url_for("admin_dashboard"))
    new_status = "active" if row["status"] == "suspended" else "suspended"
    cursor.execute("UPDATE user SET status = ? WHERE id = ?", (new_status, user_id))
    db.commit()
    flash("사용자 상태가 변경되었습니다.")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/product/<product_id>/toggle", methods=["POST"])
def admin_toggle_product(product_id):
    guard = require_login()
    if guard:
        return guard
    guard = require_admin()
    if guard:
        return guard
    if not is_valid_uuid(product_id):
        flash("잘못된 요청입니다.")
        return redirect(url_for("admin_dashboard"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT status FROM product WHERE id = ?", (product_id,))
    row = cursor.fetchone()
    if row is None:
        flash("상품을 찾을 수 없습니다.")
        return redirect(url_for("admin_dashboard"))
    new_status = "active" if row["status"] == "blocked" else "blocked"
    cursor.execute("UPDATE product SET status = ? WHERE id = ?", (new_status, product_id))
    db.commit()
    flash("상품 상태가 변경되었습니다.")
    return redirect(url_for("admin_dashboard"))


# ------------------------------------------------------------------
# 송금
# ------------------------------------------------------------------
@app.route("/remit", methods=["GET", "POST"])
def remit():
    guard = require_login()
    if guard:
        return guard
    db = get_db()
    cursor = db.cursor()

    prefill_receiver = request.args.get("to", "")

    if request.method == "POST":
        receiver_id = request.form.get("receiver_id", "").strip()
        amount_raw = request.form.get("amount", "")

        if not is_valid_uuid(receiver_id):
            flash("받는 사람 ID 형식이 올바르지 않습니다.")
            return redirect(url_for("remit"))
        if receiver_id == session["user_id"]:
            flash("자기 자신에게는 송금할 수 없습니다.")
            return redirect(url_for("remit"))
        amount = is_valid_amount(amount_raw)
        if amount is None:
            flash(f"금액은 0보다 크고 {MAX_REMIT_AMOUNT:,} 이하여야 합니다.")
            return redirect(url_for("remit"))

        cursor.execute("SELECT * FROM user WHERE id = ?", (receiver_id,))
        receiver = cursor.fetchone()
        if receiver is None or receiver["status"] != "active":
            flash("받는 사람을 찾을 수 없거나 휴면 계정입니다.")
            return redirect(url_for("remit"))

        cursor.execute("SELECT balance FROM user WHERE id = ?", (session["user_id"],))
        sender_balance = cursor.fetchone()["balance"]
        if sender_balance < amount:
            flash("잔액이 부족합니다.")
            return redirect(url_for("remit"))

        try:
            cursor.execute(
                "UPDATE user SET balance = balance - ? WHERE id = ? AND balance >= ?",
                (amount, session["user_id"], amount),
            )
            if cursor.rowcount == 0:
                db.rollback()
                flash("잔액이 부족합니다.")
                return redirect(url_for("remit"))
            cursor.execute(
                "UPDATE user SET balance = balance + ? WHERE id = ?",
                (amount, receiver_id),
            )
            remittance_id = str(uuid.uuid4())
            cursor.execute(
                "INSERT INTO remittance (id, sender_id, receiver_id, amount, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (remittance_id, session["user_id"], receiver_id, amount,
                 time.strftime("%Y-%m-%d %H:%M:%S")),
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
        flash(f"{receiver['username']}님에게 {amount:,}원을 송금했습니다.")
        return redirect(url_for("dashboard"))

    me = current_user()
    cursor.execute(
        "SELECT * FROM remittance WHERE sender_id = ? OR receiver_id = ? ORDER BY created_at DESC LIMIT 20",
        (session["user_id"], session["user_id"]),
    )
    history = cursor.fetchall()
    return render_template("remit.html", me=me, history=history, prefill_receiver=prefill_receiver)


# ------------------------------------------------------------------
# 1:1 채팅
# ------------------------------------------------------------------
@app.route("/chat/<other_id>")
def private_chat(other_id):
    guard = require_login()
    if guard:
        return guard
    if not is_valid_uuid(other_id) or other_id == session["user_id"]:
        flash("대화 상대를 찾을 수 없습니다.")
        return redirect(url_for("dashboard"))
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM user WHERE id = ?", (other_id,))
    other = cursor.fetchone()
    if other is None:
        flash("대화 상대를 찾을 수 없습니다.")
        return redirect(url_for("dashboard"))

    room = private_room_name(session["user_id"], other_id)
    cursor.execute(
        "SELECT cm.*, u.username AS sender_username FROM chat_message cm "
        "JOIN user u ON cm.sender_id = u.id "
        "WHERE cm.room = ? ORDER BY cm.created_at ASC LIMIT 200",
        (room,),
    )
    history = cursor.fetchall()
    return render_template("private_chat.html", other=other, room=room, history=history)


# ------------------------------------------------------------------
# 실시간 채팅 (Socket.IO)
# ------------------------------------------------------------------
@socketio.on("connect")
def handle_connect():
    """비로그인 상태이거나 휴면 계정이면 소켓 연결 자체를 거부한다.
    (연결이 허용된 소켓에는 전체채팅이 broadcast=True로 전달되므로,
    여기서 막지 않으면 로그인하지 않은 클라이언트도 채팅 내용을 엿볼 수 있음)
    """
    user_id = session.get("user_id")
    if not user_id:
        disconnect()
        return False

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT status FROM user WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if row is None or row["status"] != "active":
        disconnect()
        return False


@socketio.on("send_message")
def handle_send_message_event(data):
    user_id = session.get("user_id")
    if not user_id:
        disconnect()
        return
    if not isinstance(data, dict):
        return
    message = str(data.get("message", "")).strip()
    if not message or len(message) > MAX_CHAT_LEN:
        return
    if _chat_rate_limited(user_id):
        return

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username, status FROM user WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if row is None or row["status"] != "active":
        disconnect()
        return
    username = row["username"]

    message_id = str(uuid.uuid4())
    created_at = time.strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "INSERT INTO chat_message (id, room, sender_id, message, created_at) "
        "VALUES (?, 'global', ?, ?, ?)",
        (message_id, user_id, message, created_at),
    )
    db.commit()

    send({"message_id": message_id, "username": username, "message": message}, broadcast=True)


@socketio.on("join_private")
def handle_join_private(data):
    """1:1 채팅방 입장. data = {'room': '<private_chat 라우트에서 만든 room 이름>'}"""
    user_id = session.get("user_id")
    if not user_id:
        disconnect()
        return
    if not isinstance(data, dict):
        return
    room = str(data.get("room", ""))
    if not room.startswith("priv_") or user_id not in room.split("_")[1:]:
        return
    join_room(room)


@socketio.on("send_private_message")
def handle_send_private_message(data):
    user_id = session.get("user_id")
    if not user_id:
        disconnect()
        return
    if not isinstance(data, dict):
        return
    room = str(data.get("room", ""))
    message = str(data.get("message", "")).strip()
    if not room.startswith("priv_") or user_id not in room.split("_")[1:]:
        return
    if not message or len(message) > MAX_CHAT_LEN:
        return
    if _chat_rate_limited(user_id):
        return

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username, status FROM user WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if row is None or row["status"] != "active":
        disconnect()
        return
    username = row["username"]

    message_id = str(uuid.uuid4())
    created_at = time.strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "INSERT INTO chat_message (id, room, sender_id, message, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (message_id, room, user_id, message, created_at),
    )
    db.commit()

    emit(
        "private_message",
        {"message_id": message_id, "username": username, "message": message},
        room=room,
    )


# ------------------------------------------------------------------
# 에러 핸들러
# ------------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", message="페이지를 찾을 수 없습니다."), 404


@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", message="접근 권한이 없습니다."), 403


@app.errorhandler(500)
def internal_error(e):
    app.logger.exception("Internal server error")
    return render_template("error.html", message="서버 오류가 발생했습니다. 잠시 후 다시 시도해주세요."), 500


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "create-admin":
        if len(sys.argv) < 3:
            print("사용법: python app.py create-admin <username>")
            sys.exit(1)
        init_db()
        create_admin_cli(sys.argv[2])
        sys.exit(0)

    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    socketio.run(app, debug=debug_mode, allow_unsafe_werkzeug=True)
