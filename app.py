from flask import Flask, request, render_template, jsonify, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import requests
import os
import sqlite3
from datetime import datetime
import json

# Import our standalone analysis engine
from apk_analyzer import analyze_apk, compare_results

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-this-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///apkshield.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024
app.config['UPLOAD_FOLDER'] = 'uploads'

db = SQLAlchemy(app)
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# ── MobSF config (optional — used when available) ──────────────────────────
MOBSF_URL = "http://127.0.0.1:8000/api/v1"
MOBSF_API_KEY = os.environ.get("MOBSF_API_KEY", "0609fe30da73685d44130eccfde6950bcd86cbb39cca43411c3d313f3f5a7c4c")
MOBSF_HEADERS = {"Authorization": MOBSF_API_KEY}


# ============================================================
# DATABASE MODELS
# ============================================================

class User(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    is_admin      = db.Column(db.Boolean, default=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    scans         = db.relationship('ScanHistory', backref='user', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class ScanHistory(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    user_id      = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    filename     = db.Column(db.String(200), nullable=False)
    package_name = db.Column(db.String(200))
    app_name     = db.Column(db.String(200))
    file_size    = db.Column(db.Integer)
    sha256       = db.Column(db.String(64))
    md5          = db.Column(db.String(32))

    # ── Model engine results ──
    model_risk_score  = db.Column(db.Integer)
    model_verdict     = db.Column(db.String(50))
    model_findings    = db.Column(db.Text)   # JSON
    model_raw         = db.Column(db.Text)   # Full model result JSON

    # ── MobSF results (optional) ──
    mobsf_available   = db.Column(db.Boolean, default=False)
    mobsf_score       = db.Column(db.Integer)          # MobSF security score (0-100)
    mobsf_risk_score  = db.Column(db.Integer)          # Converted risk score (100 - mobsf_score)
    mobsf_verdict     = db.Column(db.String(50))
    mobsf_scan_hash   = db.Column(db.String(200))
    mobsf_findings    = db.Column(db.Text)             # JSON
    mobsf_raw         = db.Column(db.Text)             # Full MobSF result JSON

    # ── Comparison ──
    comparison        = db.Column(db.Text)             # JSON
    scan_mode         = db.Column(db.String(20), default='model_only')  # model_only | dual

    # ── Legacy fields (kept for backward compat) ──
    risk_score = db.Column(db.Integer)   # = model_risk_score (primary)
    verdict    = db.Column(db.String(50))  # = model_verdict (primary)
    findings   = db.Column(db.Text)      # = model_findings

    scan_date  = db.Column(db.DateTime, default=datetime.utcnow)

    # ── Helpers ──
    def set_model_findings(self, findings_list):
        self.model_findings = json.dumps(findings_list)
        self.findings = self.model_findings  # keep legacy in sync

    def get_model_findings(self):
        return json.loads(self.model_findings) if self.model_findings else []

    def set_mobsf_findings(self, findings_list):
        self.mobsf_findings = json.dumps(findings_list)

    def get_mobsf_findings(self):
        return json.loads(self.mobsf_findings) if self.mobsf_findings else []

    def get_comparison(self):
        return json.loads(self.comparison) if self.comparison else {}

    def get_model_raw(self):
        return json.loads(self.model_raw) if self.model_raw else {}

    def get_mobsf_raw(self):
        return json.loads(self.mobsf_raw) if self.mobsf_raw else {}

    # Legacy compatibility
    def set_findings(self, findings_list):
        self.set_model_findings(findings_list)

    def get_findings(self):
        return self.get_model_findings()


# ============================================================
# AUTH DECORATORS
# ============================================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in.', 'warning')
            return redirect(url_for('login'))
        user = db.session.get(User, session['user_id'])
        if not user or not user.is_admin:
            flash('Admin access required.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated


# ============================================================
# MOBSF HELPER
# ============================================================

def run_mobsf_scan(apk_bytes: bytes, filename: str) -> dict:
    """
    Upload and scan APK via MobSF API.
    Returns parsed result dict or None if MobSF is unavailable.
    """
    try:
        # Upload
        upload_res = requests.post(
            f"{MOBSF_URL}/upload",
            files={"file": (filename, apk_bytes, 'application/vnd.android.package-archive')},
            headers=MOBSF_HEADERS,
            timeout=60,
        )
        if upload_res.status_code != 200:
            return None

        upload_data = upload_res.json()
        scan_hash = upload_data.get("hash")
        if not scan_hash:
            return None

        # Scan
        scan_res = requests.post(
            f"{MOBSF_URL}/scan",
            headers=MOBSF_HEADERS,
            data={"hash": scan_hash},
            timeout=300,
        )
        if scan_res.status_code != 200:
            return None

        report = scan_res.json()
        mobsf_score  = int(report.get("security_score", 50))
        mobsf_risk   = 100 - mobsf_score
        pkg_name     = report.get("package_name", "Unknown")
        app_name     = report.get("app_name", "Unknown")

        # Extract MobSF findings
        findings = []
        findings.append(f"MobSF Security Score: {mobsf_score}/100")

        if report.get("permissions"):
            dangerous = [p for p, v in report["permissions"].items()
                        if isinstance(v, dict) and v.get("status", "") in ("dangerous", "normal")]
            findings.append(f"MobSF: {len(dangerous)} permissions flagged")

        if report.get("findings"):
            for category, items in report["findings"].items():
                if isinstance(items, list):
                    for item in items[:3]:
                        if isinstance(item, dict):
                            findings.append(f"MobSF [{category}]: {item.get('title', item.get('description', ''))}")
                        elif isinstance(item, str):
                            findings.append(f"MobSF [{category}]: {item}")

        # Determine MobSF verdict
        if mobsf_risk >= 70:
            mobsf_verdict = "FAKE/MALICIOUS"
        elif mobsf_risk >= 45:
            mobsf_verdict = "SUSPICIOUS"
        elif mobsf_risk >= 20:
            mobsf_verdict = "POTENTIALLY RISKY"
        else:
            mobsf_verdict = "SAFE"

        return {
            "scan_hash":    scan_hash,
            "mobsf_score":  mobsf_score,
            "risk_score":   mobsf_risk,
            "verdict":      mobsf_verdict,
            "package_name": pkg_name,
            "app_name":     app_name,
            "findings":     findings,
            "raw":          report,
        }

    except requests.exceptions.ConnectionError:
        return None  # MobSF not running
    except Exception as e:
        print(f"[MobSF] Error: {str(e)}")
        return None


# ============================================================
# ROUTES — PUBLIC
# ============================================================

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/details")
def details():
    return render_template("details.html")


# ============================================================
# ROUTES — AUTHENTICATION
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email    = request.form.get('email')
        password = request.form.get('password')
        user     = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            session['user_id']  = user.id
            session['username'] = user.username
            session['is_admin'] = user.is_admin
            flash(f'Welcome back, {user.username}!', 'success')
            # Admins go to admin panel, regular users go to dashboard
            if user.is_admin:
                return redirect(url_for('admin_dashboard'))
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.', 'danger')
    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get('username')
        email    = request.form.get('email')
        password = request.form.get('password')

        if User.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
            return redirect(url_for('signup'))
        if User.query.filter_by(username=username).first():
            flash('Username already taken.', 'danger')
            return redirect(url_for('signup'))

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template("signup.html")


@app.route("/logout")
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


# ============================================================
# ROUTES — SCANNING
# ============================================================

@app.route("/scan", methods=["POST"])
@login_required
def scan():
    """
    Main scan endpoint.
    Query param: ?mode=model_only (default) | dual
    - model_only: run only the built-in static analyzer
    - dual:       run both the model AND MobSF, then compare
    """
    # Admins manage the platform — they do not perform scans
    if session.get('is_admin'):
        return jsonify({"error": "Admin accounts cannot perform scans. Use a regular user account."}), 403
    try:
        if 'apk' not in request.files:
            return jsonify({"error": "No APK file provided"}), 400

        apk    = request.files["apk"]
        mode   = request.form.get("mode", "model_only")  # model_only | dual

        if not apk.filename:
            return jsonify({"error": "No file selected"}), 400
        if not apk.filename.lower().endswith('.apk'):
            return jsonify({"error": "File must be an APK (.apk)"}), 400

        apk_bytes = apk.read()
        filename  = apk.filename

        print(f"[Scan] User={session['username']} file={filename} mode={mode} size={len(apk_bytes)//1024}KB")

        # ── Run our standalone model ────────────────────────
        model_result = analyze_apk(apk_bytes, filename)

        if model_result.get("error"):
            return jsonify({"error": model_result["error"]}), 400

        # ── Optionally run MobSF ────────────────────────────
        mobsf_result = None
        if mode == "dual":
            mobsf_result = run_mobsf_scan(apk_bytes, filename)

        # ── Build comparison if both available ──────────────
        comparison = None
        if mobsf_result:
            comparison = compare_results(model_result, mobsf_result)

        # ── Persist to database ─────────────────────────────
        scan_record = ScanHistory(
            user_id      = session['user_id'],
            filename     = filename,
            package_name = model_result.get("package_name", "Unknown"),
            app_name     = model_result.get("app_name", "Unknown"),
            file_size    = model_result.get("file_size"),
            sha256       = model_result.get("sha256"),
            md5          = model_result.get("md5"),

            # Model results
            model_risk_score = model_result.get("risk_score"),
            model_verdict    = model_result.get("verdict"),
            model_raw        = json.dumps({
                k: v for k, v in model_result.items()
                if k not in ("all_findings",)  # keep size manageable
            }),

            # Legacy fields
            risk_score = model_result.get("risk_score"),
            verdict    = model_result.get("verdict"),

            scan_mode = mode,
        )

        # Model findings summary
        scan_record.set_model_findings(model_result.get("findings_summary", []))

        # MobSF results
        if mobsf_result:
            scan_record.mobsf_available  = True
            scan_record.mobsf_score      = mobsf_result.get("mobsf_score")
            scan_record.mobsf_risk_score = mobsf_result.get("risk_score")
            scan_record.mobsf_verdict    = mobsf_result.get("verdict")
            scan_record.mobsf_scan_hash  = mobsf_result.get("scan_hash")
            scan_record.mobsf_raw        = json.dumps(mobsf_result.get("raw", {}))
            scan_record.set_mobsf_findings(mobsf_result.get("findings", []))
        else:
            scan_record.mobsf_available = False

        # Comparison
        if comparison:
            scan_record.comparison = json.dumps(comparison)

        db.session.add(scan_record)
        db.session.commit()

        # ── Build response ───────────────────────────────────
        response = {
            "scan_id":      scan_record.id,
            "scan_mode":    mode,
            "filename":     filename,
            "package_name": model_result.get("package_name"),
            "app_name":     model_result.get("app_name"),
            "file_size":    model_result.get("file_size_human"),
            "sha256":       model_result.get("sha256"),
            "timestamp":    scan_record.scan_date.strftime("%Y-%m-%d %H:%M:%S"),

            # Model
            "model": {
                "risk_score":  model_result.get("risk_score"),
                "verdict":     model_result.get("verdict"),
                "findings":    model_result.get("findings_summary", []),
                "permissions": {
                    "total":     len(model_result.get("manifest", {}).get("permissions", [])),
                    "dangerous": len(model_result.get("dangerous_permissions", [])),
                    "combos":    model_result.get("permission_combos_triggered", []),
                },
                "dex": model_result.get("dex", {}),
                "certificate": {
                    "debug": model_result.get("certificate", {}).get("debug_cert", False),
                    "self_signed": model_result.get("certificate", {}).get("self_signed"),
                    "sha256": model_result.get("certificate", {}).get("sha256"),
                },
                "network": model_result.get("network", {}),
                "strings_scanned": model_result.get("strings_scanned", 0),
                "analysis_time": model_result.get("analysis_time"),
            },

            # MobSF (null if not run or unavailable)
            "mobsf": {
                "available":    bool(mobsf_result),
                "risk_score":   mobsf_result.get("risk_score") if mobsf_result else None,
                "mobsf_score":  mobsf_result.get("mobsf_score") if mobsf_result else None,
                "verdict":      mobsf_result.get("verdict") if mobsf_result else None,
                "findings":     mobsf_result.get("findings", []) if mobsf_result else [],
                "scan_hash":    mobsf_result.get("scan_hash") if mobsf_result else None,
            } if mode == "dual" else None,

            # Comparison (null if only model ran)
            "comparison": comparison,
        }

        return jsonify(response)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@app.route("/scan-details/<int:scan_id>")
@login_required
def scan_details(scan_id):
    scan = db.get_or_404(ScanHistory, scan_id)
    if scan.user_id != session['user_id'] and not session.get('is_admin'):
        flash('Access denied.', 'danger')
        return redirect(url_for('dashboard'))
    return render_template("scan_details.html", scan=scan)


# ============================================================
# ROUTES — USER
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard():
    # Admins should use the admin panel, not the user dashboard
    if session.get('is_admin'):
        return redirect(url_for('admin_dashboard'))

    user         = db.session.get(User, session['user_id'])
    recent_scans = ScanHistory.query.filter_by(user_id=user.id)\
                                    .order_by(ScanHistory.scan_date.desc()).limit(10).all()
    total_scans  = ScanHistory.query.filter_by(user_id=user.id).count()

    # Count verdicts across ALL scans for accurate stats
    all_scans = ScanHistory.query.filter_by(user_id=user.id).all()
    malicious_count  = sum(1 for s in all_scans if s.model_verdict and
                           ('MALICIOUS' in s.model_verdict or 'FAKE' in s.model_verdict))
    safe_count       = sum(1 for s in all_scans if s.model_verdict and
                           s.model_verdict.strip().upper() == 'SAFE')
    suspicious_count = sum(1 for s in all_scans if s.model_verdict and
                           'SUSPICIOUS' in s.model_verdict)

    return render_template("dashboard.html",
                           user=user,
                           recent_scans=recent_scans,
                           total_scans=total_scans,
                           malicious_count=malicious_count,
                           safe_count=safe_count,
                           suspicious_count=suspicious_count)


@app.route("/my-scans")
@login_required
def my_scans():
    user  = db.session.get(User, session['user_id'])
    scans = ScanHistory.query.filter_by(user_id=user.id)\
                             .order_by(ScanHistory.scan_date.desc()).all()
    return render_template("my_scans.html", scans=scans)


# ============================================================
# ROUTES — ADMIN
# ============================================================

@app.route("/admin")
@admin_required
def admin_dashboard():
    all_scans = ScanHistory.query.all()
    malicious_count  = sum(1 for s in all_scans if s.model_verdict and
                           ('MALICIOUS' in s.model_verdict or 'FAKE' in s.model_verdict))
    safe_count       = sum(1 for s in all_scans if s.model_verdict and
                           s.model_verdict.strip().upper() == 'SAFE')
    suspicious_count = sum(1 for s in all_scans if s.model_verdict and
                           'SUSPICIOUS' in s.model_verdict)
    return render_template("admin_dashboard.html",
        total_users      = User.query.count(),
        total_scans      = ScanHistory.query.count(),
        malicious_count  = malicious_count,
        safe_count       = safe_count,
        suspicious_count = suspicious_count,
        recent_scans     = ScanHistory.query.order_by(ScanHistory.scan_date.desc()).limit(20).all(),
        users            = User.query.all(),
    )


@app.route("/admin/users")
@admin_required
def admin_users():
    return render_template("admin_users.html", users=User.query.all())


@app.route("/admin/user/<int:user_id>")
@admin_required
def admin_user_details(user_id):
    user  = db.get_or_404(User, user_id)
    scans = ScanHistory.query.filter_by(user_id=user.id)\
                             .order_by(ScanHistory.scan_date.desc()).all()
    return render_template("admin_user_details.html", user=user, scans=scans)


@app.route("/admin/delete-user/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    user = db.get_or_404(User, user_id)
    if user.is_admin:
        flash('Cannot delete admin users.', 'danger')
        return redirect(url_for('admin_users'))
    ScanHistory.query.filter_by(user_id=user.id).delete()
    db.session.delete(user)
    db.session.commit()
    flash(f'User {user.username} deleted.', 'success')
    return redirect(url_for('admin_users'))


# ============================================================
# ROUTES — UTILITY
# ============================================================

@app.route("/health")
def health_check():
    mobsf_ok = False
    try:
        r = requests.get("http://127.0.0.1:8000", timeout=3)
        mobsf_ok = r.status_code == 200
    except Exception:
        pass
    return jsonify({
        "status":       "healthy",
        "model_engine": "active",
        "mobsf":        "connected" if mobsf_ok else "disconnected",
        "dual_mode":    mobsf_ok,
    })


@app.route("/api/mobsf-status")
def mobsf_status():
    """Quick endpoint to check if MobSF is available (used by frontend)."""
    try:
        r = requests.get("http://127.0.0.1:8000", timeout=3)
        return jsonify({"available": r.status_code == 200})
    except Exception:
        return jsonify({"available": False})


# ============================================================
# DATABASE MIGRATION
# ============================================================

def migrate_db():
    """
    Safely add new columns to an existing database without dropping data.
    New columns added in v2 (dual-engine update) are listed here.
    Safe to run on every startup — skips columns that already exist.
    """
    # Find the SQLite file — Flask puts it in instance/ or same dir
    possible_paths = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'apkshield.db'),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), 'apkshield.db'),
    ]
    db_path = next((p for p in possible_paths if os.path.exists(p)), None)
    if not db_path:
        return  # DB not created yet — init_db will handle it fresh

    new_columns = [
        ("scan_history", "file_size",         "INTEGER"),
        ("scan_history", "sha256",             "VARCHAR(64)"),
        ("scan_history", "md5",                "VARCHAR(32)"),
        ("scan_history", "model_risk_score",   "INTEGER"),
        ("scan_history", "model_verdict",      "VARCHAR(50)"),
        ("scan_history", "model_findings",     "TEXT"),
        ("scan_history", "model_raw",          "TEXT"),
        ("scan_history", "mobsf_available",    "BOOLEAN DEFAULT 0"),
        ("scan_history", "mobsf_score",        "INTEGER"),
        ("scan_history", "mobsf_risk_score",   "INTEGER"),
        ("scan_history", "mobsf_verdict",      "VARCHAR(50)"),
        ("scan_history", "mobsf_scan_hash",    "VARCHAR(200)"),
        ("scan_history", "mobsf_findings",     "TEXT"),
        ("scan_history", "mobsf_raw",          "TEXT"),
        ("scan_history", "comparison",         "TEXT"),
        ("scan_history", "scan_mode",          "VARCHAR(20) DEFAULT 'model_only'"),
    ]

    conn   = sqlite3.connect(db_path)
    cursor = conn.cursor()
    added  = []

    for table, column, col_type in new_columns:
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")
            added.append(column)
        except sqlite3.OperationalError as e:
            if "duplicate column name" not in str(e).lower():
                print(f"[migrate] Warning — {table}.{column}: {e}")

    # Backfill old rows: copy risk_score/verdict/findings into model_ columns
    try:
        cursor.execute("""
            UPDATE scan_history
            SET model_risk_score = risk_score,
                model_verdict    = verdict,
                model_findings   = findings,
                scan_mode        = 'model_only',
                mobsf_available  = 0
            WHERE model_risk_score IS NULL AND risk_score IS NOT NULL
        """)
    except Exception as e:
        print(f"[migrate] Backfill warning: {e}")

    conn.commit()
    conn.close()

    if added:
        print(f"✓ DB migrated — added: {', '.join(added)}")
    else:
        print("✓ DB schema already up to date")


# ============================================================
# DATABASE INIT
# ============================================================

def init_db():
    with app.app_context():
        # Run migration first (adds new columns to existing DB)
        migrate_db()
        # Then create any tables that don't exist yet
        db.create_all()
        # Create default admin account if missing
        admin = User.query.filter_by(email='admin@apkshield.com').first()
        if not admin:
            admin = User(username='admin', email='admin@apkshield.com', is_admin=True)
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
            print("✓ Admin created: admin@apkshield.com / admin123")


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)
