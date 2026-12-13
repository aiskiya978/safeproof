import hashlib
import os
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.utils import secure_filename
import mysql.connector
from mysql.connector import Error

app = Flask(__name__)
app.secret_key = "safeproof-stage2-secret-key"

# Konfigurasi folder upload
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

ALLOWED_EXTENSIONS = {"png", "jpeg", "jpg", "pdf", "webp"}

#Konfigurasi Koneksi MySQL (Sesuaikan dengan MySQL Docker kamu)
DB_CONFIG = {
    "host": "127.0.0.1",
    "port": 3306,
    "user": "root",
    "password": "root",
    "database": "db_safeproof",
}

def get_db_connection():
    return mysql.connector.connect(**DB_CONFIG)


def ensure_demo_user():
    """Membuat 1 user default jika tabel users masih kosong agar foreign key cases.user_id valid."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM users LIMIT 1")
    user = cursor.fetchone()
    if not user:
        cursor.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s)",
            ("demo_student", "demo@safeproof.local", "placeholder_hash_stage2"),
        )
        conn.commit()
        user_id = cursor.lastrowid
    else:
        user_id = user["id"]
    cursor.close()
    conn.close()
    return user_id


def log_activity(cursor, case_id, action, details, evidence_id=None):
    """Mencatat jejak audit (audit trail) ke tabel activity_logs."""
    cursor.execute(
        """
        INSERT INTO activity_logs (case_id, evidence_id, action, details)
        VALUES (%s, %s, %s, %s)
        """,
        (case_id, evidence_id, action, details),
    )


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def calculate_sha256_from_path(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def calculate_sha256_from_stream(file_stream):
    """Menghitung SHA-256 langsung dari memori saat verifikasi tanpa menyimpan file ulang."""
    sha256_hash = hashlib.sha256()
    for byte_block in iter(lambda: file_stream.read(4096), b""):
        sha256_hash.update(byte_block)
    file_stream.seek(0)
    return sha256_hash.hexdigest()


# ==========================================
# 1. HALAMAN UTAMA: MANAJEMEN KASUS
# ==========================================
@app.route("/", methods=["GET", "POST"])
def index():
    try:
        user_id = ensure_demo_user()
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()

            if not title:
                flash("Judul kasus wajib diisi.", "warning")
            else:
                cursor.execute(
                    "INSERT INTO cases (user_id, title, description) VALUES (%s, %s, %s)",
                    (user_id, title, description),
                )
                new_case_id = cursor.lastrowid
                log_activity(cursor, new_case_id, "CREATE_CASE", f"Kasus '{title}' dibuat.")
                conn.commit()
                flash("Kasus baru berhasil dibuat!", "success")
                return redirect(url_for("case_detail", case_id=new_case_id))

        cursor.execute(
            """
            SELECT c.*, COUNT(e.id) AS total_evidences
            FROM cases c
            LEFT JOIN evidences e ON c.id = e.case_id
            WHERE c.user_id = %s
            GROUP BY c.id
            ORDER BY c.created_at DESC
            """,
            (user_id,),
        )
        cases = cursor.fetchall()
        cursor.close()
        conn.close()
        return render_template("index.html", cases=cases)

    except Error as e:
        flash(f"Gagal terhubung ke database MySQL: {e}", "danger")
        return render_template("index.html", cases=[])


# ==========================================
# 2. DETAIL KASUS: SIMPAN BUKTI & LOG AKTIVITAS
# ==========================================
@app.route("/case/<int:case_id>", methods=["GET", "POST"])
def case_detail(case_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
    case = cursor.fetchone()
    if not case:
        cursor.close()
        conn.close()
        flash("Kasus tidak ditemukan.", "danger")
        return redirect(url_for("index"))

    if request.method == "POST":
        file = request.files.get("evidence_file")
        platform = request.form.get("platform", "").strip()
        perpetrator = request.form.get("perpetrator_username", "").strip()
        incident_date_raw = request.form.get("incident_date", "").strip()
        incident_notes = request.form.get("incident_notes", "").strip()

        incident_date = incident_date_raw.replace("T", " ") if incident_date_raw else None

        if not file or file.filename == "":
            flash("Pilih file bukti terlebih dahulu.", "warning")
        elif not allowed_file(file.filename):
            flash("Format file tidak didukung. Gunakan PNG, JPEG, JPG, PDF, atau WEBP.", "danger")
        else:
            original_name = secure_filename(file.filename)
            timestamp_prefix = datetime.now().strftime("%Y%m%d_%H%M%S_")
            saved_filename = timestamp_prefix + original_name
            file_path = os.path.join(app.config["UPLOAD_FOLDER"], saved_filename)
            file.save(file_path)

            file_size = os.path.getsize(file_path)
            sha256_value = calculate_sha256_from_path(file_path)
            relative_path = f"uploads/{saved_filename}"

            cursor.execute(
                """
                INSERT INTO evidences
                (case_id, file_name, file_path, file_size, sha256_hash, platform, perpetrator_username, incident_date, incident_notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    case_id,
                    original_name,
                    relative_path,
                    file_size,
                    sha256_value,
                    platform or None,
                    perpetrator or None,
                    incident_date,
                    incident_notes or None,
                ),
            )
            evidence_id = cursor.lastrowid
            log_activity(
                cursor,
                case_id,
                "UPLOAD_EVIDENCE",
                f"Mengunggah '{original_name}' (SHA-256: {sha256_value[:16]}...)",
                evidence_id=evidence_id,
            )
            conn.commit()
            flash("Bukti berhasil disimpan ke database dan hash SHA-256 tercatat!", "success")
            return redirect(url_for("case_detail", case_id=case_id))

    cursor.execute("SELECT * FROM evidences WHERE case_id = %s ORDER BY uploaded_at DESC", (case_id,))
    evidences = cursor.fetchall()

    cursor.execute("SELECT * FROM activity_logs WHERE case_id = %s ORDER BY created_at DESC", (case_id,))
    logs = cursor.fetchall()

    cursor.close()
    conn.close()
    return render_template("case_detail.html", case=case, evidences=evidences, logs=logs)


# ==========================================
# 3. VERIFIKASI INTEGRITAS FILE (SHA-256)
# ==========================================
@app.route("/verify/<int:evidence_id>", methods=["GET", "POST"])
def verify_evidence(evidence_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute(
        """
        SELECT e.*, c.title AS case_title
        FROM evidences e
        JOIN cases c ON e.case_id = c.id
        WHERE e.id = %s
        """,
        (evidence_id,),
    )
    evidence = cursor.fetchone()
    if not evidence:
        cursor.close()
        conn.close()
        flash("Data bukti tidak ditemukan.", "danger")
        return redirect(url_for("index"))

    verify_result = None

    if request.method == "POST":
        file = request.files.get("verify_file")
        if not file or file.filename == "":
            flash("Pilih file yang ingin diverifikasi.", "warning")
        else:
            uploaded_hash = calculate_sha256_from_stream(file.stream)
            is_match = uploaded_hash == evidence["sha256_hash"]

            verify_result = {
                "checked_filename": secure_filename(file.filename),
                "uploaded_hash": uploaded_hash,
                "original_hash": evidence["sha256_hash"],
                "is_match": is_match,
                "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }

            if is_match:
                log_activity(
                    cursor,
                    evidence["case_id"],
                    "VERIFY_MATCH",
                    f"Verifikasi COCOK untuk '{evidence['file_name']}' (diuji dengan '{verify_result['checked_filename']}').",
                    evidence_id=evidence["id"],
                )
            else:
                log_activity(
                    cursor,
                    evidence["case_id"],
                    "VERIFY_MODIFIED",
                    f"Verifikasi TIDAK COCOK untuk '{evidence['file_name']}'! File uji '{verify_result['checked_filename']}' telah berubah.",
                    evidence_id=evidence["id"],
                )
            conn.commit()

    cursor.close()
    conn.close()
    return render_template("verify.html", evidence=evidence, result=verify_result)


if __name__ == "__main__":
    app.run(debug=True, port=5001)