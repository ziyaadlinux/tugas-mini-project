import os
import sqlite3
import uuid
from functools import wraps
from flask import (
    Flask, abort, flash, redirect, render_template,
    request, send_from_directory, session, url_for,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "data", "uploads")
ALLOWED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}


def _require_secret_key() -> str:
    secret = (os.environ.get("SECRET_KEY") or "").strip()
    if len(secret) < 8:
        raise RuntimeError("Environment variable SECRET_KEY wajib diisi (min. 8 karakter)")
    return secret


app = Flask(__name__)
app.secret_key = _require_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")
)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

default_db_path = os.path.join(BASE_DIR, "data", "restoran.db")
DB_PATH = os.environ.get("DB_PATH", default_db_path)
if not os.path.isabs(DB_PATH):
    DB_PATH = os.path.join(BASE_DIR, DB_PATH)

SYNC_ENV_PASSWORDS = os.environ.get("SYNC_ENV_PASSWORDS", "true").lower() in ("1", "true", "yes")


def get_db():
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _upsert_env_user(conn, username, password, role):
    if not username or not password:
        return

    existing = conn.execute(
        "SELECT id, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if existing is None:
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )
    elif SYNC_ENV_PASSWORDS and not check_password_hash(existing["password_hash"], password):
        conn.execute(
            "UPDATE users SET password_hash = ?, role = ? WHERE id = ?",
            (generate_password_hash(password), role, existing["id"]),
        )


def init_db():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    conn = get_db()
    try:
        users_table = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
        ).fetchone()
        if users_table and "KASIR" not in (users_table["sql"] or "").upper():
            conn.execute("ALTER TABLE users RENAME TO users_legacy")
            conn.execute("""
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'KASIR'))
                )
            """)
            conn.execute("""
                INSERT INTO users (id, username, password_hash, role)
                SELECT id, username, password_hash,
                    CASE WHEN role = 'USER' THEN 'KASIR' ELSE role END
                FROM users_legacy
            """)
            conn.execute("DROP TABLE users_legacy")
        else:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'KASIR'))
                )
            """)
        conn.execute("UPDATE users SET role = 'KASIR' WHERE role = 'USER'")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS menu (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama TEXT NOT NULL,
                kategori TEXT NOT NULL,
                harga INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'Tersedia',
                emoji TEXT DEFAULT '🍽️',
                image_filename TEXT
            )
        """)
        menu_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(menu)").fetchall()
        }
        if "image_filename" not in menu_columns:
            conn.execute("ALTER TABLE menu ADD COLUMN image_filename TEXT")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS pesanan (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama_pelanggan TEXT NOT NULL,
                menu_id INTEGER NOT NULL,
                jumlah INTEGER NOT NULL,
                total INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'Menunggu',
                kode_transaksi TEXT,
                kasir_id INTEGER,
                kasir_username TEXT,
                cara_makan TEXT NOT NULL DEFAULT 'Makan di Tempat',
                metode_pembayaran TEXT NOT NULL DEFAULT 'Tunai',
                status_pembayaran TEXT NOT NULL DEFAULT 'Menunggu',
                dibuat_pada TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (menu_id) REFERENCES menu(id)
            )
        """)
        order_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(pesanan)").fetchall()
        }
        new_order_columns = {
            "kode_transaksi": "TEXT",
            "kasir_id": "INTEGER",
            "kasir_username": "TEXT",
            "cara_makan": "TEXT NOT NULL DEFAULT 'Makan di Tempat'",
            "metode_pembayaran": "TEXT NOT NULL DEFAULT 'Tunai'",
            "status_pembayaran": "TEXT NOT NULL DEFAULT 'Menunggu'",
            "dibuat_pada": "TEXT",
        }
        for column, definition in new_order_columns.items():
            if column not in order_columns:
                conn.execute(f"ALTER TABLE pesanan ADD COLUMN {column} {definition}")
        conn.execute(
            "UPDATE pesanan SET kode_transaksi = 'LAMA-' || id "
            "WHERE kode_transaksi IS NULL OR kode_transaksi = ''"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_pesanan_kode_transaksi ON pesanan(kode_transaksi)"
        )
        if "status_pembayaran" not in order_columns:
            conn.execute("""
                UPDATE pesanan
                SET status_pembayaran = CASE WHEN status = 'Selesai' THEN 'Lunas' ELSE 'Menunggu' END
            """)
        conn.execute(
            "UPDATE pesanan SET dibuat_pada = CURRENT_TIMESTAMP WHERE dibuat_pada IS NULL OR dibuat_pada = ''"
        )
        conn.execute("""
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT,
                status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED')),
                ip_address TEXT,
                waktu TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
            )
        """)

        admin_user = os.environ.get("ADMIN_USERNAME", "admin").strip()
        admin_pass = os.environ.get("ADMIN_PASSWORD")
        cashier_user = os.environ.get("KASIR_USERNAME", os.environ.get("USER_USERNAME", "kasir")).strip()
        cashier_pass = os.environ.get("KASIR_PASSWORD", os.environ.get("USER_PASSWORD"))

        _upsert_env_user(conn, admin_user, admin_pass, "ADMIN")
        _upsert_env_user(conn, cashier_user, cashier_pass, "KASIR")

        if conn.execute("SELECT COUNT(*) FROM menu").fetchone()[0] == 0:
            sample_menu = [
                ("Sate Maranggi Spesial", "Makanan Utama", 45000, "Tersedia", "🍢"),
                ("Nasi Goreng Rempah", "Makanan Utama", 32000, "Tersedia", "🍛"),
                ("Es Teh Leci Segar", "Minuman", 18000, "Tersedia", "🧋"),
                ("Matcha Latte Creamy", "Minuman", 28000, "Tersedia", "🍵"),
                ("Pisang Goreng Karamel", "Dessert", 22000, "Tersedia", "🍌"),
                ("Tiramisu Classic", "Dessert", 35000, "Habis", "🍰"),
            ]
            conn.executemany(
                "INSERT INTO menu (nama, kategori, harga, status, emoji) VALUES (?, ?, ?, ?, ?)",
                sample_menu,
            )
        conn.commit()
    finally:
        conn.close()


def _record_login_log(username, role, status):
    ip_address = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO login_logs (username, role, status, ip_address) VALUES (?, ?, ?, ?)",
            (username or "-", role, status, ip_address),
        )
        conn.commit()
    finally:
        conn.close()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Silakan login terlebih dahulu.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if session.get("role") != "ADMIN":
            flash("ACCESS DENIED! Halaman ini khusus Administrator.", "danger")
            return render_template(
                "dashboard.html",
                denied=True,
                menus=[],
                orders=[],
                total_omzet=0,
                qris_ready=False,
            ), 403
        return f(*args, **kwargs)
    return decorated


def cashier_required(f):
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if session.get("role") != "KASIR":
            flash("Fitur ini khusus akun kasir.", "danger")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated


def _parse_positive_int(raw_value):
    try:
        value = int(raw_value)
        return value if value > 0 else None
    except (TypeError, ValueError):
        return None


def _save_menu_image(upload):
    if not upload or not upload.filename:
        return None

    extension = os.path.splitext(secure_filename(upload.filename))[1].lower()
    signature = upload.stream.read(12)
    upload.stream.seek(0)
    valid_signature = (
        (extension in (".jpg", ".jpeg") and signature.startswith(b"\xff\xd8\xff"))
        or (extension == ".png" and signature.startswith(b"\x89PNG\r\n\x1a\n"))
        or (
            extension == ".webp"
            and signature.startswith(b"RIFF")
            and signature[8:12] == b"WEBP"
        )
    )
    if extension not in ALLOWED_IMAGE_EXTENSIONS or not valid_signature:
        raise ValueError("Gunakan foto JPG, PNG, atau WebP yang valid.")

    filename = f"{uuid.uuid4().hex}{extension}"
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    upload.save(os.path.join(UPLOAD_FOLDER, filename))
    return filename


def _remove_menu_image(filename):
    if filename:
        try:
            os.remove(os.path.join(UPLOAD_FOLDER, os.path.basename(filename)))
        except FileNotFoundError:
            pass


@app.route("/uploads/<filename>")
@login_required
def uploaded_file(filename):
    safe_name = os.path.basename(filename)
    return send_from_directory(UPLOAD_FOLDER, safe_name)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = get_db()
        try:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            _record_login_log(user["username"], user["role"], "SUCCESS")
            flash(f"Selamat datang, {user['username']} ({user['role']})!", "success")
            return redirect(url_for("dashboard"))

        _record_login_log(username, user["role"] if user else None, "FAILED")
        flash("Username atau password salah!", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Anda telah logout dengan aman.", "info")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    if session.get("role") == "ADMIN":
        return redirect(url_for("admin_revenue"))
    conn = get_db()
    try:
        menus = conn.execute("SELECT * FROM menu ORDER BY id DESC").fetchall()
        orders = conn.execute("""
            SELECT MIN(p.id) AS id, p.kode_transaksi, p.nama_pelanggan,
                GROUP_CONCAT(m.emoji || ' ' || m.nama || ' × ' || p.jumlah, ', ') AS daftar_menu,
                SUM(p.jumlah) AS jumlah, SUM(p.total) AS total,
                MAX(p.cara_makan) AS cara_makan,
                MAX(p.metode_pembayaran) AS metode_pembayaran,
                MAX(p.status_pembayaran) AS status_pembayaran,
                MAX(p.status) AS status, MAX(p.dibuat_pada) AS dibuat_pada
            FROM pesanan p JOIN menu m ON p.menu_id = m.id
            WHERE p.kasir_id = ?
            GROUP BY p.kode_transaksi, p.nama_pelanggan
            ORDER BY MAX(p.id) DESC
        """, (session["user_id"],)).fetchall()
        total_omzet = conn.execute(
            "SELECT COALESCE(SUM(total), 0) FROM pesanan "
            "WHERE kasir_id = ? AND status_pembayaran = 'Lunas'",
            (session["user_id"],),
        ).fetchone()[0]
        qris = conn.execute(
            "SELECT 1 FROM app_settings WHERE key = 'qris_image'"
        ).fetchone()
    finally:
        conn.close()
    return render_template(
        "dashboard.html", menus=menus, orders=orders, total_omzet=total_omzet,
        qris_ready=bool(qris),
    )


@app.route("/pesan", methods=["POST"])
@cashier_required
def tambah_pesanan():
    nama_pelanggan = request.form.get("nama_pelanggan", "").strip() or "Pelanggan Umum"
    menu_ids = request.form.getlist("menu_id")
    quantities = request.form.getlist("jumlah")
    cara_makan = request.form.get("cara_makan", "")
    metode_pembayaran = request.form.get("metode_pembayaran", "")

    if (
        not menu_ids
        or len(menu_ids) != len(quantities)
        or len(menu_ids) > 30
        or len(nama_pelanggan) > 100
        or cara_makan not in ("Makan di Tempat", "Dibawa Pulang")
        or metode_pembayaran not in ("Tunai", "QRIS")
    ):
        flash("Keranjang, cara makan, atau metode pembayaran tidak valid.", "warning")
        return redirect(url_for("dashboard"))

    cart = {}
    for raw_menu_id, raw_quantity in zip(menu_ids, quantities):
        menu_id = _parse_positive_int(raw_menu_id)
        quantity = _parse_positive_int(raw_quantity)
        if not menu_id or not quantity:
            flash("Menu atau jumlah pesanan tidak valid.", "warning")
            return redirect(url_for("dashboard"))
        cart[menu_id] = cart.get(menu_id, 0) + quantity
        if cart[menu_id] > 20:
            flash("Jumlah tiap menu maksimal 20.", "warning")
            return redirect(url_for("dashboard"))

    conn = get_db()
    try:
        placeholders = ",".join("?" for _ in cart)
        items = conn.execute(
            f"SELECT * FROM menu WHERE id IN ({placeholders})", tuple(cart)
        ).fetchall()
        qris_image = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'qris_image'"
        ).fetchone()
        if metode_pembayaran == "QRIS" and not qris_image:
            flash("Admin harus mengunggah kode QRIS restoran sebelum menerima pembayaran QRIS.", "warning")
            return redirect(url_for("dashboard"))
        if len(items) != len(cart) or any(item["status"] != "Tersedia" for item in items):
            flash("Satu atau beberapa menu tidak tersedia atau tidak ditemukan.", "warning")
            return redirect(url_for("dashboard"))

        kode_transaksi = f"NB-{uuid.uuid4().hex[:12].upper()}"
        status_pembayaran = "Lunas" if metode_pembayaran == "Tunai" else "Menunggu"
        conn.executemany(
            """INSERT INTO pesanan (
                nama_pelanggan, menu_id, jumlah, total, kode_transaksi, kasir_id,
                kasir_username, cara_makan, metode_pembayaran, status_pembayaran
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    nama_pelanggan, item["id"], cart[item["id"]],
                    item["harga"] * cart[item["id"]], kode_transaksi,
                    session["user_id"], session["username"], cara_makan,
                    metode_pembayaran, status_pembayaran,
                )
                for item in items
            ],
        )
        order_id = conn.execute(
            "SELECT MIN(id) FROM pesanan WHERE kode_transaksi = ?", (kode_transaksi,)
        ).fetchone()[0]
        conn.commit()
        if metode_pembayaran == "QRIS":
            return redirect(url_for("pembayaran_qris", order_id=order_id))
        flash("Pembayaran tunai berhasil dicatat.", "success")
        return redirect(url_for("struk_pesanan", order_id=order_id))
    finally:
        conn.close()


# === AREA KHUSUS ADMIN (RBAC) ===
@app.route("/admin", methods=["GET"])
@admin_required
def admin_panel():
    return redirect(url_for("admin_revenue"))


@app.route("/admin/audit-login", methods=["GET"])
@admin_required
def admin_audit_login():
    conn = get_db()
    try:
        logs = conn.execute(
            "SELECT id, username, role, status, ip_address, waktu "
            "FROM login_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
    finally:
        conn.close()
    return render_template("admin_audit_login.html", logs=logs)


@app.route("/admin/pendapatan", methods=["GET"])
@admin_required
def admin_revenue():
    conn = get_db()
    try:
        sales_summary = conn.execute("""
            SELECT
                COALESCE(SUM(CASE WHEN date(dibuat_pada, 'localtime') = date('now', 'localtime')
                    THEN total ELSE 0 END), 0) AS hari_ini,
                COALESCE(SUM(CASE WHEN strftime('%Y-%m', dibuat_pada, 'localtime') =
                    strftime('%Y-%m', 'now', 'localtime') THEN total ELSE 0 END), 0) AS bulan_ini,
                COALESCE(SUM(total), 0) AS sepanjang_waktu,
                COUNT(DISTINCT kode_transaksi) AS jumlah_transaksi
            FROM pesanan WHERE status_pembayaran = 'Lunas'
        """).fetchone()
        daily_sales = conn.execute("""
            SELECT date(dibuat_pada, 'localtime') AS tanggal,
                SUM(total) AS total_penjualan,
                COUNT(DISTINCT kode_transaksi) AS jumlah_transaksi
            FROM pesanan
            WHERE status_pembayaran = 'Lunas'
                AND date(dibuat_pada, 'localtime') >= date('now', 'localtime', '-6 day')
            GROUP BY date(dibuat_pada, 'localtime')
            ORDER BY tanggal DESC
        """).fetchall()
        payment_sales = conn.execute("""
            SELECT metode_pembayaran, SUM(total) AS total_penjualan,
                COUNT(DISTINCT kode_transaksi) AS jumlah_transaksi
            FROM pesanan WHERE status_pembayaran = 'Lunas'
            GROUP BY metode_pembayaran ORDER BY total_penjualan DESC
        """).fetchall()
        best_sellers = conn.execute("""
            SELECT m.nama, m.emoji, SUM(p.jumlah) AS jumlah_terjual,
                SUM(p.total) AS total_penjualan
            FROM pesanan p JOIN menu m ON p.menu_id = m.id
            WHERE p.status_pembayaran = 'Lunas'
            GROUP BY p.menu_id, m.nama, m.emoji
            ORDER BY jumlah_terjual DESC, total_penjualan DESC
        """).fetchall()
    finally:
        conn.close()
    return render_template(
        "admin_revenue.html", sales_summary=sales_summary, daily_sales=daily_sales,
        payment_sales=payment_sales, best_sellers=best_sellers,
    )


@app.route("/admin/kasir", methods=["GET"])
@admin_required
def admin_cashiers():
    conn = get_db()
    try:
        cashiers = conn.execute(
            "SELECT id, username FROM users WHERE role = 'KASIR' ORDER BY username"
        ).fetchall()
        cashier_sales = conn.execute("""
            SELECT p.kasir_id, p.kasir_username AS username,
                CASE WHEN u.id IS NULL THEN 0 ELSE 1 END AS aktif,
                COUNT(DISTINCT p.kode_transaksi) AS jumlah_transaksi,
                COALESCE(SUM(p.total), 0) AS total_penjualan
            FROM pesanan p LEFT JOIN users u ON p.kasir_id = u.id
            WHERE p.status_pembayaran = 'Lunas' AND p.kasir_id IS NOT NULL
            GROUP BY p.kasir_id, p.kasir_username, u.id
            ORDER BY total_penjualan DESC
        """).fetchall()
        pending_orders = conn.execute("""
            SELECT MIN(id) AS id, kode_transaksi, nama_pelanggan,
                SUM(total) AS total, MAX(metode_pembayaran) AS metode_pembayaran
            FROM pesanan
            WHERE status_pembayaran = 'Lunas' AND status != 'Selesai'
            GROUP BY kode_transaksi, nama_pelanggan
            ORDER BY MAX(id) DESC
        """).fetchall()
    finally:
        conn.close()
    return render_template(
        "admin_cashiers.html", cashiers=cashiers, cashier_sales=cashier_sales,
        pending_orders=pending_orders,
    )


@app.route("/admin/menu", methods=["GET"])
@admin_required
def admin_menu():
    conn = get_db()
    try:
        menus = conn.execute("SELECT * FROM menu ORDER BY id DESC").fetchall()
        qris = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'qris_image'"
        ).fetchone()
    finally:
        conn.close()
    return render_template(
        "admin_menu.html", menus=menus, qris_image=qris["value"] if qris else None,
    )


@app.route("/admin/kasir/add", methods=["POST"])
@admin_required
def add_cashier():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not username or len(username) > 80 or len(password) < 8:
        flash("Username wajib diisi (maksimal 80 karakter) dan password minimal 8 karakter.", "warning")
        return redirect(url_for("admin_cashiers"))
    try:
        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'KASIR')",
                (username, generate_password_hash(password)),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.IntegrityError:
        flash("Username tersebut sudah digunakan.", "warning")
        return redirect(url_for("admin_cashiers"))
    flash("Akun kasir berhasil dibuat.", "success")
    return redirect(url_for("admin_cashiers"))


@app.route("/admin/kasir/delete/<int:user_id>", methods=["POST"])
@admin_required
def delete_cashier(user_id):
    conn = get_db()
    try:
        cashier = conn.execute(
            "SELECT id FROM users WHERE id = ? AND role = 'KASIR'", (user_id,)
        ).fetchone()
        if cashier is None:
            flash("Akun kasir tidak ditemukan.", "warning")
        else:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            flash("Akun kasir berhasil dihapus. Riwayat penjualannya tetap tersimpan.", "success")
    finally:
        conn.close()
    return redirect(url_for("admin_cashiers"))


@app.route("/admin/qris", methods=["POST"])
@admin_required
def upload_qris():
    try:
        filename = _save_menu_image(request.files.get("qris"))
    except ValueError as error:
        flash(str(error), "warning")
        return redirect(url_for("admin_menu"))
    if not filename:
        flash("Pilih gambar QRIS restoran terlebih dahulu.", "warning")
        return redirect(url_for("admin_menu"))

    conn = get_db()
    try:
        previous = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'qris_image'"
        ).fetchone()
        conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('qris_image', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (filename,),
        )
        conn.commit()
        if previous:
            _remove_menu_image(previous["value"])
    except sqlite3.Error:
        _remove_menu_image(filename)
        raise
    finally:
        conn.close()
    flash("Kode QRIS restoran berhasil diperbarui.", "success")
    return redirect(url_for("admin_menu"))


@app.route("/admin/menu/add", methods=["POST"])
@admin_required
def add_menu():
    nama = request.form.get("nama", "").strip()
    kategori = request.form.get("kategori", "").strip()
    harga = _parse_positive_int(request.form.get("harga"))
    status = request.form.get("status", "Tersedia")
    if status not in ("Tersedia", "Habis"):
        status = "Tersedia"
    emoji = (request.form.get("emoji") or "🍽️").strip()

    if not nama or not kategori or not harga:
        flash("Nama, kategori, dan harga menu wajib diisi dengan benar.", "warning")
        return redirect(url_for("admin_menu"))

    try:
        image_filename = _save_menu_image(request.files.get("foto"))
    except ValueError as error:
        flash(str(error), "warning")
        return redirect(url_for("admin_menu"))

    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO menu (nama, kategori, harga, status, emoji, image_filename) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (nama, kategori, harga, status, emoji, image_filename),
        )
        conn.commit()
    except sqlite3.Error:
        _remove_menu_image(image_filename)
        raise
    finally:
        conn.close()
    flash("Menu baru berhasil ditambahkan!", "success")
    return redirect(url_for("admin_menu"))


@app.route("/admin/menu/update/<int:menu_id>", methods=["POST"])
@admin_required
def update_menu(menu_id):
    nama = request.form.get("nama", "").strip()
    kategori = request.form.get("kategori", "").strip()
    harga = _parse_positive_int(request.form.get("harga"))
    status = request.form.get("status", "Tersedia")
    emoji = (request.form.get("emoji") or "🍽️").strip()
    if status not in ("Tersedia", "Habis"):
        status = "Tersedia"
    if not nama or not kategori or not harga:
        flash("Nama, kategori, dan harga menu wajib diisi dengan benar.", "warning")
        return redirect(url_for("admin_menu"))

    conn = get_db()
    try:
        item = conn.execute(
            "SELECT image_filename FROM menu WHERE id = ?", (menu_id,)
        ).fetchone()
        if item is None:
            flash("Menu tidak ditemukan.", "warning")
            return redirect(url_for("admin_menu"))

        try:
            new_image_filename = _save_menu_image(request.files.get("foto"))
        except ValueError as error:
            flash(str(error), "warning")
            return redirect(url_for("admin_menu"))

        image_filename = new_image_filename or item["image_filename"]
        try:
            conn.execute(
                "UPDATE menu SET nama = ?, kategori = ?, harga = ?, status = ?, "
                "emoji = ?, image_filename = ? WHERE id = ?",
                (nama, kategori, harga, status, emoji, image_filename, menu_id),
            )
            conn.commit()
        except sqlite3.Error:
            _remove_menu_image(new_image_filename)
            raise
        if new_image_filename:
            _remove_menu_image(item["image_filename"])
    finally:
        conn.close()
    flash("Menu berhasil diperbarui.", "success")
    return redirect(url_for("admin_menu"))


@app.route("/admin/menu/toggle/<int:menu_id>", methods=["POST"])
@admin_required
def toggle_menu(menu_id):
    conn = get_db()
    try:
        item = conn.execute("SELECT status FROM menu WHERE id = ?", (menu_id,)).fetchone()
        if item:
            new_status = "Habis" if item["status"] == "Tersedia" else "Tersedia"
            conn.execute("UPDATE menu SET status = ? WHERE id = ?", (new_status, menu_id))
            conn.commit()
            flash("Status ketersediaan menu diperbarui.", "info")
    finally:
        conn.close()
    return redirect(url_for("admin_menu"))


@app.route("/admin/menu/delete/<int:menu_id>", methods=["POST"])
@admin_required
def delete_menu(menu_id):
    conn = get_db()
    try:
        order_count = conn.execute(
            "SELECT COUNT(*) FROM pesanan WHERE menu_id = ?", (menu_id,)
        ).fetchone()[0]
        if order_count > 0:
            flash("Menu tidak bisa dihapus karena sudah tercatat di riwayat pesanan.", "warning")
            return redirect(url_for("admin_menu"))

        item = conn.execute(
            "SELECT image_filename FROM menu WHERE id = ?", (menu_id,)
        ).fetchone()
        conn.execute("DELETE FROM menu WHERE id = ?", (menu_id,))
        conn.commit()
        if item:
            _remove_menu_image(item["image_filename"])
        flash("Menu berhasil dihapus.", "warning")
    finally:
        conn.close()
    return redirect(url_for("admin_menu"))


@app.route("/admin/pesanan/selesai/<int:order_id>", methods=["POST"])
@admin_required
def selesai_pesanan(order_id):
    conn = get_db()
    try:
        order = conn.execute(
            "SELECT kode_transaksi FROM pesanan WHERE id = ?", (order_id,)
        ).fetchone()
        if order:
            conn.execute(
                "UPDATE pesanan SET status = 'Selesai' WHERE kode_transaksi = ?",
                (order["kode_transaksi"],),
            )
        conn.commit()
    finally:
        conn.close()
    flash("Status pesanan diperbarui menjadi Selesai!", "success")
    return redirect(url_for("admin_cashiers"))


def _transaction_for_current_user(conn, order_id):
    order = conn.execute("""
        SELECT p.*, m.nama AS nama_menu, m.emoji
        FROM pesanan p JOIN menu m ON p.menu_id = m.id
        WHERE p.id = ?
    """, (order_id,)).fetchone()
    if order is None:
        abort(404)
    if session.get("role") != "ADMIN" and order["kasir_id"] != session.get("user_id"):
        abort(404)
    if order["kode_transaksi"]:
        items = conn.execute("""
            SELECT p.*, m.nama AS nama_menu, m.emoji
            FROM pesanan p JOIN menu m ON p.menu_id = m.id
            WHERE p.kode_transaksi = ?
            ORDER BY p.id
        """, (order["kode_transaksi"],)).fetchall()
    else:
        items = [order]
    transaction = dict(order)
    transaction["items"] = items
    transaction["total"] = sum(item["total"] for item in items)
    return transaction


@app.route("/kasir/pembayaran/<int:order_id>")
@login_required
def pembayaran_qris(order_id):
    if session.get("role") not in ("ADMIN", "KASIR"):
        abort(403)
    conn = get_db()
    try:
        order = _transaction_for_current_user(conn, order_id)
        qris = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'qris_image'"
        ).fetchone()
    finally:
        conn.close()
    if order["metode_pembayaran"] != "QRIS":
        return redirect(url_for("struk_pesanan", order_id=order_id))
    if order["status_pembayaran"] == "Lunas":
        return redirect(url_for("struk_pesanan", order_id=order_id))
    return render_template(
        "payment.html", order=order, qris_image=qris["value"] if qris else None
    )


@app.route("/kasir/pembayaran/<int:order_id>/konfirmasi", methods=["POST"])
@login_required
def konfirmasi_pembayaran(order_id):
    if session.get("role") not in ("ADMIN", "KASIR"):
        abort(403)
    conn = get_db()
    try:
        order = _transaction_for_current_user(conn, order_id)
        if order["metode_pembayaran"] != "QRIS":
            abort(400)
        if order["status_pembayaran"] != "Lunas":
            if order["kode_transaksi"]:
                conn.execute(
                    "UPDATE pesanan SET status_pembayaran = 'Lunas' WHERE kode_transaksi = ?",
                    (order["kode_transaksi"],),
                )
            else:
                conn.execute(
                    "UPDATE pesanan SET status_pembayaran = 'Lunas' WHERE id = ?",
                    (order_id,),
                )
            conn.commit()
    finally:
        conn.close()
    flash("Pembayaran QRIS dikonfirmasi. Struk siap dicetak.", "success")
    return redirect(url_for("struk_pesanan", order_id=order_id))


@app.route("/kasir/struk/<int:order_id>")
@login_required
def struk_pesanan(order_id):
    if session.get("role") not in ("ADMIN", "KASIR"):
        abort(403)
    conn = get_db()
    try:
        order = _transaction_for_current_user(conn, order_id)
    finally:
        conn.close()
    if order["status_pembayaran"] != "Lunas":
        return redirect(url_for("pembayaran_qris", order_id=order_id))
    return render_template("receipt.html", order=order)


# Dipanggil saat import oleh Gunicorn maupun saat run langsung
init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)