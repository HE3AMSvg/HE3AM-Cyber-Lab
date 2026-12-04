import os, re, socket, ssl, time, ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
import requests

app = Flask(__name__)
app.secret_key = os.environ.get("HE3AM_SECRET_KEY", "CHANGE-THIS-SECRET-KEY-BEFORE-ONLINE-USE")
ADMIN_USER = os.environ.get("HE3AM_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("HE3AM_ADMIN_PASSWORD", "")
ADMIN_HASH = generate_password_hash(ADMIN_PASSWORD) if ADMIN_PASSWORD else None
ALLOWED_DOMAINS = {x.strip().lower() for x in os.environ.get("HE3AM_ALLOWED_DOMAINS", "example.com").split(",") if x.strip()}
SCAN_LOG = []
LAST_SCAN = {}

def normalize_domain(raw):
    raw = raw.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None, 443):
            raise ValueError("فقط آدرس HTTPS استاندارد مجاز است.")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("فقط نام دامنه را وارد کن؛ بدون مسیر یا پارامتر.")
        host = parsed.hostname or ""
    else:
        host = raw
    host = host.rstrip(".").lower()
    if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9.-]+", host):
        raise ValueError("نام دامنه معتبر نیست.")
    if host not in ALLOWED_DOMAINS:
        raise ValueError("این دامنه در فهرست مجاز پروژه نیست.")
    return host

def public_dns_check(host):
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos})
        if not ips:
            raise ValueError("DNS پاسخی نداد.")
        for value in ips:
            ip = ipaddress.ip_address(value)
            if not ip.is_global:
                raise ValueError("دامنه به IP عمومی resolve نمی‌شود؛ اسکن متوقف شد.")
        return ips
    except socket.gaierror:
        raise ValueError("دامنه پیدا نشد یا DNS در دسترس نیست.")

def scan_domain(host):
    ips = public_dns_check(host)
    url = "https://" + host + "/"
    try:
        response = requests.get(url, timeout=8, allow_redirects=False,
                                headers={"User-Agent": "HE3AM-Cyber-Lab/1.0"})
    except requests.RequestException as exc:
        raise ValueError("اتصال HTTPS برقرار نشد: " + str(exc)[:150])

    headers = response.headers
    checks = [
        ("Strict-Transport-Security", "HSTS"),
        ("Content-Security-Policy", "CSP"),
        ("X-Content-Type-Options", "X-Content-Type-Options"),
        ("X-Frame-Options", "X-Frame-Options"),
        ("Referrer-Policy", "Referrer-Policy"),
    ]
    header_results = [{"name": label, "present": key in headers,
                       "value": headers.get(key, "")[:180]} for key, label in checks]
    tls = {"valid": False, "expires": None, "issuer": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
                tls["valid"] = True
                tls["expires"] = cert.get("notAfter")
                tls["issuer"] = str(cert.get("issuer", ""))[:180]
    except (OSError, ssl.SSLError):
        pass

    return {
        "domain": host,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "resolved_ips": ips,
        "http_status": response.status_code,
        "https_tls": tls,
        "security_headers": header_results,
        "redirect_not_followed": response.is_redirect,
        "note": "این بررسی سطحی است و جایگزین ممیزی حرفه‌ای امنیت نیست."
    }

def logged_in():
    return session.get("user") == ADMIN_USER

@app.route("/", methods=["GET"])
def index():
    if not logged_in():
        return redirect(url_for("login"))
    return render_template("index.html", allowed=sorted(ALLOWED_DOMAINS),
                           history=SCAN_LOG[-8:][::-1])

@app.route("/login", methods=["GET", "POST"])
def login():
    if not ADMIN_HASH:
        return render_template("setup.html")
    if request.method == "POST":
        user = request.form.get("username", "")
        password = request.form.get("password", "")
        if user == ADMIN_USER and check_password_hash(ADMIN_HASH, password):
            session.clear()
            session["user"] = ADMIN_USER
            return redirect(url_for("index"))
        flash("نام کاربری یا رمز عبور اشتباه است.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/scan", methods=["POST"])
def scan():
    if not logged_in():
        return jsonify({"error": "ابتدا وارد شو."}), 401
    now = time.time()
    if now - LAST_SCAN.get(session["user"], 0) < 20:
        return jsonify({"error": "برای اسکن بعدی ۲۰ ثانیه صبر کن."}), 429
    try:
        host = normalize_domain(request.form.get("domain", ""))
        result = scan_domain(host)
        LAST_SCAN[session["user"]] = now
        SCAN_LOG.append(result)
        del SCAN_LOG[:-30]
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response

if __name__ == "__main__":
    # Local-only by default. For online deployment, use a production WSGI server
    # behind HTTPS and a firewall; do not expose Flask's development server.
    app.run(host="127.0.0.1", port=5000, debug=False)
