import os
import hashlib
import mysql.connector
from mysql.connector import Error
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, send_from_directory
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

# ==========================================
# BAGIAN 1: INISIALISASI, KONFIGURASI & HELPER
# ==========================================
app = Flask(__name__)
app.secret_key = 'safeproof_secret_key_ganti_saat_produksi'

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024  # Maksimal 32 MB

ALLOWED_EXTENSIONS = {
    'png', 'jpg', 'jpeg', 'gif', 'webp',
    'pdf', 'txt', 'doc', 'docx',
    'mp4', 'mov', 'avi', 'mp3', 'wav', 'zip'
}

DB_CONFIG = {
    'host': '127.0.0.1',
    'port': 3306,
    'user': 'root',
    'password': 'root',
    'database': 'db_safeproof'
}


def get_db_connection():
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        return conn
    except Error as e:
        print(f"[DB ERROR] Gagal terhubung ke MySQL: {e}")
        return None


def allowed_file(filename):
    if not filename or not isinstance(filename, str):
        return False
    if '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for byte_block in iter(lambda: f.read(4096), b''):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def resolve_evidence_path(ev):
    raw_path = ev.get('file_path') or ev.get('stored_filename') or ''
    if not raw_path:
        return ''
    if os.path.isabs(raw_path) and os.path.exists(raw_path):
        return raw_path
    return os.path.join(app.config['UPLOAD_FOLDER'], os.path.basename(raw_path))


def check_evidence_integrity(ev):
    file_path = resolve_evidence_path(ev)

    if not file_path or not os.path.exists(file_path):
        return {
            'status': 'MISSING',
            'label': 'File Hilang',
            'badge_theme': 'warning',
            'current_hash': None
        }

    current_hash = calculate_sha256(file_path)
    if current_hash == ev.get('sha256_hash'):
        return {
            'status': 'VALID',
            'label': 'Asli (Terverifikasi)',
            'badge_theme': 'success',
            'current_hash': current_hash
        }
    else:
        return {
            'status': 'TAMPERED',
            'label': 'Berubah / Dimodifikasi',
            'badge_theme': 'danger',
            'current_hash': current_hash
        }


def log_activity(user_id, case_id, evidence_id, action, details=''):
    conn = get_db_connection()
    if not conn:
        return
    try:
        cursor = conn.cursor()
        query = """
            INSERT INTO activity_logs (case_id, evidence_id, action, details, created_at)
            VALUES (%s, %s, %s, %s, %s)
        """
        cursor.execute(query, (case_id, evidence_id, action, details, datetime.now()))
        conn.commit()
    except Error as e:
        print(f"[LOG ERROR] Gagal menyimpan log aktivitas: {e}")
    finally:
        cursor.close()
        conn.close()


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Silakan login terlebih dahulu untuk mengakses halaman ini.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


# ==========================================
# BAGIAN 2: AUTENTIKASI & PROFIL USER
# ==========================================
@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        if not username or not email or not password:
            flash('Semua kolom wajib diisi.', 'danger')
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(password)

        conn = get_db_connection()
        if not conn:
            flash('Koneksi ke database gagal. Pastikan server MySQL berjalan.', 'danger')
            return redirect(url_for('register'))

        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s)",
                (username, email, hashed_pw)
            )
            conn.commit()
            flash('Registrasi berhasil! Silakan login.', 'success')
            return redirect(url_for('login'))
        except Error as e:
            flash(f'Gagal mendaftar: {e.msg}', 'danger')
        finally:
            cursor.close()
            conn.close()

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        conn = get_db_connection()
        if not conn:
            flash('Koneksi ke database gagal.', 'danger')
            return redirect(url_for('login'))

        try:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
            user = cursor.fetchone()

            if user and check_password_hash(user['password_hash'], password):
                session['user_id'] = user['id']
                session['username'] = user['username']
                flash(f"Selamat datang kembali, {user['username']}!", 'success')
                return redirect(url_for('index'))
            else:
                flash('Username atau password salah.', 'danger')
        except Error as e:
            flash(f'Terjadi kesalahan sistem: {e.msg}', 'danger')
        finally:
            cursor.close()
            conn.close()

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Anda telah keluar dari sistem.', 'info')
    return redirect(url_for('login'))


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('index'))

    user = None
    stats = {'total_cases': 0, 'total_evidences': 0}

    try:
        cursor = conn.cursor(dictionary=True)

        if request.method == 'POST':
            current_password = request.form.get('current_password', '')
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')

            cursor.execute("SELECT * FROM users WHERE id = %s", (session['user_id'],))
            user_data = cursor.fetchone()

            if not user_data or not check_password_hash(user_data['password_hash'], current_password):
                flash('Password lama tidak sesuai.', 'danger')
                return redirect(url_for('profile'))

            if len(new_password) < 6:
                flash('Password baru minimal 6 karakter.', 'warning')
                return redirect(url_for('profile'))

            if new_password != confirm_password:
                flash('Konfirmasi password baru tidak cocok.', 'warning')
                return redirect(url_for('profile'))

            new_hash = generate_password_hash(new_password)
            cursor.execute(
                "UPDATE users SET password_hash = %s WHERE id = %s",
                (new_hash, session['user_id'])
            )
            conn.commit()
            flash('Password berhasil diperbarui!', 'success')
            return redirect(url_for('profile'))

        cursor.execute(
            "SELECT id, username, email, created_at FROM users WHERE id = %s",
            (session['user_id'],)
        )
        user = cursor.fetchone()

        cursor.execute("SELECT COUNT(*) AS total FROM cases WHERE user_id = %s", (session['user_id'],))
        stats['total_cases'] = cursor.fetchone()['total']

        cursor.execute("""
            SELECT COUNT(e.id) AS total
            FROM evidences e
            JOIN cases c ON e.case_id = c.id
            WHERE c.user_id = %s
        """, (session['user_id'],))
        stats['total_evidences'] = cursor.fetchone()['total']

    except Error as e:
        flash(f'Gagal memuat profil: {e.msg}', 'danger')
    finally:
        cursor.close()
        conn.close()

    return render_template('profile.html', user=user, stats=stats)


# ==========================================
# BAGIAN 3: MANAJEMEN KASUS (DASHBOARD, BUAT KASUS, DETAIL)
# ==========================================
@app.route('/')
@login_required
def index():
    conn = get_db_connection()
    if not conn:
        flash('Tidak dapat terhubung ke database.', 'danger')
        return render_template('index.html', cases=[])

    cases = []
    try:
        cursor = conn.cursor(dictionary=True)
        query = """
            SELECT c.*, COUNT(e.id) AS total_evidences
            FROM cases c
            LEFT JOIN evidences e ON c.id = e.case_id
            WHERE c.user_id = %s
            GROUP BY c.id
            ORDER BY c.created_at DESC
        """
        cursor.execute(query, (session['user_id'],))
        cases = cursor.fetchall()
    except Error as e:
        flash(f'Gagal memuat daftar kasus: {e.msg}', 'danger')
    finally:
        cursor.close()
        conn.close()

    return render_template('index.html', cases=cases)


@app.route('/case/create', methods=['POST'])
@login_required
def create_case():
    title = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()

    if not title:
        flash('Judul kasus tidak boleh kosong.', 'warning')
        return redirect(url_for('index'))

    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('index'))

    try:
        cursor = conn.cursor()
        query = """
            INSERT INTO cases (user_id, title, description, created_at)
            VALUES (%s, %s, %s, %s)
        """
        cursor.execute(query, (session['user_id'], title, description, datetime.now()))
        conn.commit()
        new_case_id = cursor.lastrowid

        log_activity(session['user_id'], new_case_id, None, 'CREATE_CASE', f'Membuat kasus: {title}')
        flash('Kasus baru berhasil ditambahkan.', 'success')
    except Error as e:
        flash(f'Error saat menyimpan kasus: {e.msg}', 'danger')
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('index'))


@app.route('/case/<int:case_id>', methods=['GET', 'POST'])
@login_required
def case_detail(case_id):
    if request.method == 'POST':
        return upload_evidence(case_id)

    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('index'))

    case = None
    evidences = []
    logs = []

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT * FROM cases WHERE id = %s AND user_id = %s",
            (case_id, session['user_id'])
        )
        case = cursor.fetchone()

        if not case:
            flash('Kasus tidak ditemukan atau Anda tidak memiliki akses.', 'warning')
            return redirect(url_for('index'))

        cursor.execute(
            "SELECT * FROM evidences WHERE case_id = %s ORDER BY uploaded_at DESC",
            (case_id,)
        )
        evidences = cursor.fetchall()

        for ev in evidences:
            ev['file_name'] = ev.get('file_name') or ev.get('original_filename') or '-'
            ev['incident_notes'] = ev.get('incident_notes') or ev.get('notes') or ''
            ev['integrity'] = check_evidence_integrity(ev)

        cursor.execute(
            "SELECT * FROM activity_logs WHERE case_id = %s ORDER BY created_at DESC",
            (case_id,)
        )
        logs = cursor.fetchall()
    except Error as e:
        flash(f'Gagal memuat detail kasus: {e.msg}', 'danger')
    finally:
        cursor.close()
        conn.close()

    return render_template('case_detail.html', case=case, evidences=evidences, logs=logs)


# ==========================================
# BAGIAN 4: BUKTI DIGITAL, VERIFIKASI & LAPORAN SIAP CETAK
# ==========================================
@app.route('/case/<int:case_id>/upload', methods=['POST'])
@login_required
def upload_evidence(case_id):
    uploaded_files = request.files.getlist('evidence_file')
    platform = request.form.get('platform', '').strip()
    perpetrator_username = request.form.get('perpetrator_username', '').strip()
    incident_date = request.form.get('incident_date') or None
    incident_notes = request.form.get('incident_notes', '').strip()

    if not uploaded_files or uploaded_files[0].filename == '':
        flash('Pilih minimal satu file bukti untuk diunggah.', 'warning')
        return redirect(url_for('case_detail', case_id=case_id))

    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('case_detail', case_id=case_id))

    success_count = 0
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id FROM cases WHERE id = %s AND user_id = %s",
            (case_id, session['user_id'])
        )
        if not cursor.fetchone():
            flash('Akses ditolak.', 'danger')
            return redirect(url_for('index'))

        for file in uploaded_files:
            if not file or not file.filename:
                continue

            if not allowed_file(file.filename):
                flash(f'Format file "{file.filename}" tidak diizinkan.', 'warning')
                continue

            original_filename = secure_filename(file.filename)
            timestamp_prefix = datetime.now().strftime('%Y%m%d_%H%M%S_')
            stored_filename = f"case{case_id}_{timestamp_prefix}{original_filename}"
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)

            file.save(file_path)

            file_size = os.path.getsize(file_path)
            sha256_hash = calculate_sha256(file_path)

            query = """
                INSERT INTO evidences
                (case_id, file_name, file_path, file_size, sha256_hash,
                 platform, perpetrator_username, incident_date, incident_notes, uploaded_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """
            cursor.execute(query, (
                case_id,
                original_filename,
                file_path,
                file_size,
                sha256_hash,
                platform,
                perpetrator_username,
                incident_date,
                incident_notes,
                datetime.now()
            ))
            conn.commit()
            evidence_id = cursor.lastrowid

            log_activity(
                session['user_id'],
                case_id,
                evidence_id,
                'UPLOAD_EVIDENCE',
                f'Unggah file {original_filename} (SHA-256: {sha256_hash[:16]}...)'
            )
            success_count += 1

        if success_count > 0:
            flash(f'{success_count} file bukti berhasil diunggah dan SHA-256 tercatat!', 'success')

    except Error as e:
        flash(f'Error database saat menyimpan bukti: {e.msg}', 'danger')
    except Exception as e:
        flash(f'Terjadi kesalahan saat memproses file: {str(e)}', 'danger')
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('case_detail', case_id=case_id))


@app.route('/case/<int:case_id>/audit', methods=['POST'])
@login_required
def audit_case_files(case_id):
    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('case_detail', case_id=case_id))

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id FROM cases WHERE id = %s AND user_id = %s",
            (case_id, session['user_id'])
        )
        if not cursor.fetchone():
            flash('Akses ditolak.', 'danger')
            return redirect(url_for('index'))

        cursor.execute("SELECT * FROM evidences WHERE case_id = %s", (case_id,))
        evidences = cursor.fetchall()

        valid_cnt, tampered_cnt, missing_cnt = 0, 0, 0
        for ev in evidences:
            status = check_evidence_integrity(ev)['status']
            if status == 'VALID':
                valid_cnt += 1
            elif status == 'TAMPERED':
                tampered_cnt += 1
            else:
                missing_cnt += 1

        summary = f"Audit selesai: {valid_cnt} Asli, {tampered_cnt} Berubah, {missing_cnt} Hilang."
        log_activity(session['user_id'], case_id, None, 'AUDIT_FILES', summary)

        if tampered_cnt > 0 or missing_cnt > 0:
            flash(summary, 'danger')
        else:
            flash(summary, 'success')
    except Error as e:
        flash(f'Gagal menjalankan audit: {e.msg}', 'danger')
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for('case_detail', case_id=case_id))


@app.route('/evidence/<int:evidence_id>/verify', methods=['GET', 'POST'])
@login_required
def verify_evidence(evidence_id):
    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('index'))

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT e.* FROM evidences e
            JOIN cases c ON e.case_id = c.id
            WHERE e.id = %s AND c.user_id = %s
        """, (evidence_id, session['user_id']))
        evidence = cursor.fetchone()

        if not evidence:
            flash('Data bukti tidak ditemukan atau akses ditolak.', 'danger')
            return redirect(url_for('index'))

        case_id = evidence['case_id']
        display_name = evidence.get('file_name') or evidence.get('original_filename') or 'file'
        file_path = resolve_evidence_path(evidence)

        if not file_path or not os.path.exists(file_path):
            log_activity(session['user_id'], case_id, evidence_id, 'VERIFY_FAILED', 'File fisik hilang dari server')
            flash('PERINGATAN: File fisik tidak ditemukan di penyimpanan!', 'danger')
            return redirect(url_for('case_detail', case_id=case_id))

        current_hash = calculate_sha256(file_path)
        is_valid = (current_hash == evidence['sha256_hash'])

        if is_valid:
            log_activity(session['user_id'], case_id, evidence_id, 'VERIFY_SUCCESS', 'Integritas file VALID (SHA-256 cocok)')
            flash(f"VALID: Integritas file '{display_name}' terjamin utuh.", 'success')
        else:
            log_activity(session['user_id'], case_id, evidence_id, 'VERIFY_TAMPERED', 'Hash tidak cocok! File telah dimodifikasi')
            flash(f"BAHAYA: Hash file '{display_name}' BERUBAH! Kemungkinan telah dimodifikasi.", 'danger')

        return redirect(url_for('case_detail', case_id=case_id))

    except Error as e:
        flash(f'Gagal melakukan verifikasi: {e.msg}', 'danger')
        return redirect(url_for('index'))
    finally:
        cursor.close()
        conn.close()


@app.route('/uploads/<path:filename>')
@login_required
def download_file(filename):
    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('index'))

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT e.id FROM evidences e
            JOIN cases c ON e.case_id = c.id
            WHERE (e.file_path LIKE %s OR e.file_name = %s) AND c.user_id = %s
        """, (f"%{filename}", filename, session['user_id']))
        if not cursor.fetchone():
            flash('Anda tidak memiliki izin mengakses file ini.', 'danger')
            return redirect(url_for('index'))
    finally:
        cursor.close()
        conn.close()

    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)


@app.route('/case/<int:case_id>/report')
@login_required
def case_report(case_id):
    conn = get_db_connection()
    if not conn:
        flash('Koneksi database gagal.', 'danger')
        return redirect(url_for('index'))

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT c.*, u.username, u.email
            FROM cases c
            JOIN users u ON c.user_id = u.id
            WHERE c.id = %s AND c.user_id = %s
        """, (case_id, session['user_id']))
        case = cursor.fetchone()

        if not case:
            flash('Kasus tidak ditemukan.', 'warning')
            return redirect(url_for('index'))

        cursor.execute("SELECT * FROM evidences WHERE case_id = %s ORDER BY uploaded_at ASC", (case_id,))
        evidences = cursor.fetchall()

        for ev in evidences:
            ev['file_name'] = ev.get('file_name') or ev.get('original_filename') or '-'
            ev['incident_notes'] = ev.get('incident_notes') or ev.get('notes') or ''

        cursor.execute("SELECT * FROM activity_logs WHERE case_id = %s ORDER BY created_at ASC", (case_id,))
        logs = cursor.fetchall()

        log_activity(session['user_id'], case_id, None, 'GENERATE_REPORT', 'Mencetak laporan kasus')

        return render_template(
            'report.html',
            case=case,
            evidences=evidences,
            logs=logs,
            generated_at=datetime.now()
        )
    except Error as e:
        flash(f'Gagal membuat laporan: {e.msg}', 'danger')
        return redirect(url_for('case_detail', case_id=case_id))
    finally:
        cursor.close()
        conn.close()


# ==========================================
# JALANKAN SERVER
# ==========================================
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
