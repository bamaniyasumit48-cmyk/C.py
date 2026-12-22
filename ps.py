"""
PS SERVER - multi-user bot + website hosting (like Telegram bot-hosting services)

What it does:
  - Admin (you) + up to 150 other users, each with their own account
  - Sign up needs an INVITE CODE that only the admin can create
  - Every user can host their own bots (Python main.py / Node index.js, as .zip)
    and static websites (.zip with index.html)
  - Every bot runs in its own locked-down Docker container
    (RAM / CPU / process limits, read-only filesystem, no root, isolated network)
  - Per-user limits (max bots / max sites), global limit on total bots
  - Users only see and control THEIR OWN bots (admin can see everything)
  - Admin panel: create invites, disable / delete users, change limits,
    reset passwords, see server load
  - Web dashboard at  http://IP:5000/   (works nicely on phone)

Setup (Windows):
  1. Install Docker Desktop and START it (needed only for bots, sites work without it)
  2. pip install flask waitress psutil
  3. In CMD, in this folder:
       set ADMIN_USER=psadmin
       set ADMIN_PASSWORD=YourStrongPassword
       python ps_real_server.py
     (ADMIN_PASSWORD is only needed the first time, to create the admin account)
  4. Open http://localhost:5000/ , login as admin, go to Admin -> create invites,
     give the codes to your users.

Setup (Ubuntu VPS - recommended for real use):
  sudo apt install -y docker.io python3-pip
  sudo usermod -aG docker $USER      # logout/login after this
  pip3 install flask waitress psutil --break-system-packages
  export ADMIN_USER=psadmin ADMIN_PASSWORD='strong-password'
  python3 ps_real_server.py

Optional environment variables:
  SERVER_NAME      default "PS SERVER"
  PORT / HOST      default 5000 / 0.0.0.0
  MAX_USERS        default 150 (normal users, admin not counted)
  MAX_TOTAL_BOTS   default 60  (all users together)
  MEMORY_LIMIT     default 128m per bot,  CPU_LIMIT default 0.25 per bot
  REQUIRE_INVITE   default 1   (set 0 for open sign-up)
  API_KEY          optional admin key (>=16 chars) for scripts: header X-API-Key
  TRUST_PROXY      set 1 only if you run behind Cloudflare/nginx

Bot rules (tell your users):
  - Zip must contain main.py (Python) or index.js (Node) in the root
  - Put libraries in requirements.txt / package.json
  - Filesystem is READ-ONLY. Write files only in /app/data (kept) or /tmp (temporary)
  - Put tokens in the Env box, not inside the code
"""
import hmac
import html
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import threading
import time
import zipfile
from collections import defaultdict, deque
from contextlib import contextmanager
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, g, jsonify, redirect, request,
                   send_from_directory, session)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------- config ---
SERVER_NAME = os.environ.get("SERVER_NAME", "PS SERVER")
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "5000"))
API_KEY = os.environ.get("API_KEY", "")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin").strip().lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
REQUIRE_INVITE = os.environ.get("REQUIRE_INVITE", "1") != "0"

ROOT = Path(__file__).parent
BASE_DIR = ROOT / "bots"
ENV_DIR = BASE_DIR / ".env"
SITES_DIR = ROOT / "sites"
DB_PATH = ROOT / "hosting.db"
SECRET_FILE = ROOT / "secret.key"

MAX_USERS = int(os.environ.get("MAX_USERS", "150"))
DEFAULT_MAX_BOTS = 2
DEFAULT_MAX_SITES = 3
MAX_TOTAL_BOTS = int(os.environ.get("MAX_TOTAL_BOTS", "60"))
MIN_FREE_GB = 3                      # refuse new deploys if disk is nearly full

MEMORY_LIMIT = os.environ.get("MEMORY_LIMIT", "128m")
CPU_LIMIT = os.environ.get("CPU_LIMIT", "0.25")
PIDS_LIMIT = "100"
READ_ONLY_FS = True
NETWORK = "botnet"

MAX_UPLOAD_MB = 50
MAX_UNZIPPED_MB = 200
MAX_SITE_UNZIPPED_MB = 100
MAX_FILES = 2000
BUILD_TIMEOUT = 600
DOCKER_TIMEOUT = 60
MAX_CONCURRENT_BUILDS = 2

FAIL_LIMIT = 10                      # wrong logins / invite guesses ...
FAIL_WINDOW = 60                     # ... per this many seconds per IP

for d in (BASE_DIR, ENV_DIR, SITES_DIR):
    d.mkdir(exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = 7 * 24 * 3600
if os.environ.get("TRUST_PROXY") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

if SECRET_FILE.exists():
    app.secret_key = SECRET_FILE.read_text().strip()
else:
    app.secret_key = secrets.token_hex(32)
    SECRET_FILE.write_text(app.secret_key)
    try:
        SECRET_FILE.chmod(0o600)
    except OSError:
        pass

NAME_RE = re.compile(r"^[a-z0-9_-]{1,20}$")
USER_RE = re.compile(r"^[a-z0-9_-]{3,20}$")
ENV_LINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=[^\r\n]*$")
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


# -------------------------------------------------------------- database ---
@contextmanager
def dbc():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init_db():
    with dbc() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pw TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            active INTEGER NOT NULL DEFAULT 1,
            max_bots INTEGER NOT NULL,
            max_sites INTEGER NOT NULL,
            created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS bots(
            owner INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            created REAL NOT NULL,
            PRIMARY KEY(owner, name));
        CREATE TABLE IF NOT EXISTS invites(
            code TEXT PRIMARY KEY,
            created REAL NOT NULL,
            used_by INTEGER);
        """)
        has_admin = c.execute(
            "SELECT 1 FROM users WHERE role='admin'").fetchone()
        if not has_admin:
            if len(ADMIN_PASSWORD) < 8 or not USER_RE.match(ADMIN_USER):
                raise SystemExit(
                    "First run: create the admin account.\n"
                    "  set ADMIN_USER=psadmin\n"
                    "  set ADMIN_PASSWORD=at-least-8-characters\n"
                    "then run again (Linux: use export instead of set).")
            c.execute(
                "INSERT INTO users(username,pw,role,max_bots,max_sites,created)"
                " VALUES(?,?,?,?,?,?)",
                (ADMIN_USER, generate_password_hash(ADMIN_PASSWORD), "admin",
                 10, 20, time.time()))
            print(f"Admin account '{ADMIN_USER}' created.")


# --------------------------------------------------------------- helpers ---
def docker(*args, timeout=DOCKER_TIMEOUT):
    try:
        r = subprocess.run(["docker", *args], capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "docker command timed out"
    except FileNotFoundError:
        return False, "docker is not installed"
    return r.returncode == 0, (r.stdout + r.stderr).strip()


_fails = defaultdict(deque)


def rate_blocked(key):
    now = time.time()
    q = _fails[key]
    while q and now - q[0] > FAIL_WINDOW:
        q.popleft()
    return len(q) >= FAIL_LIMIT


def rate_fail(key):
    _fails[key].append(time.time())


def valid_name(name):
    return bool(name) and NAME_RE.match(name) is not None


class Busy(Exception):
    pass


_locks = {}
_locks_guard = threading.Lock()
_quota_lock = threading.Lock()
_build_slots = threading.Semaphore(MAX_CONCURRENT_BUILDS)


@contextmanager
def bot_lock(key):
    with _locks_guard:
        lock = _locks.setdefault(key, threading.Lock())
    if not lock.acquire(blocking=False):
        raise Busy()
    try:
        yield
    finally:
        lock.release()


@app.errorhandler(Busy)
def _busy(_):
    return jsonify(error="busy (another operation running), try again"), 409


@app.errorhandler(413)
def _too_big(_):
    return jsonify(error=f"upload too large (max {MAX_UPLOAD_MB}MB)"), 413


# internal (docker-level) names are namespaced by owner id so users never clash
def iname(uid, name):
    return f"u{uid}-{name}"


def cname(i):
    return f"bot_{i}"


def image(i):
    return f"botimg_{i}"


def env_path(i):
    return ENV_DIR / f"{i}.env"


def ensure_network():
    ok, _ = docker("network", "inspect", NETWORK)
    if not ok:
        docker("network", "create",
               "--opt", "com.docker.network.bridge.enable_icc=false", NETWORK)


def parse_env(text):
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not ENV_LINE_RE.match(line):
            raise ValueError(f"bad env line (use KEY=VALUE): {line[:40]}")
        lines.append(line)
    if len(lines) > 100:
        raise ValueError("too many env variables (max 100)")
    return "\n".join(lines) + ("\n" if lines else "")


def safe_extract(zip_path, dest, max_mb=MAX_UNZIPPED_MB):
    dest = dest.resolve()
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES:
            raise ValueError(f"too many files in zip (max {MAX_FILES})")
        if sum(i.file_size for i in infos) > max_mb * 1024 * 1024:
            raise ValueError(f"zip too big after extraction (max {max_mb}MB)")
        for i in infos:
            if (i.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("symlinks are not allowed in zip")
            target = (dest / i.filename).resolve()
            if target != dest and dest not in target.parents:
                raise ValueError("unsafe path in zip")
        z.extractall(dest)


def flatten_single_folder(d):
    shutil.rmtree(d / "__MACOSX", ignore_errors=True)
    items = list(d.iterdir())
    if len(items) == 1 and items[0].is_dir():
        inner = items[0].rename(d / ".__inner")
        for p in inner.iterdir():
            shutil.move(str(p), str(d / p.name))
        inner.rmdir()


def write_dockerfile(bot_dir):
    if (bot_dir / "main.py").exists():
        req = ("RUN pip install --no-cache-dir -r requirements.txt\n"
               if (bot_dir / "requirements.txt").exists() else "")
        content = (
            "FROM python:3.12-slim\n"
            "ENV PYTHONUNBUFFERED=1 HOME=/tmp\n"
            "WORKDIR /app\nCOPY . .\n"
            f"{req}"
            "RUN useradd -u 1000 bot && mkdir -p /app/data "
            "&& chown -R 1000:1000 /app/data\n"
            "USER 1000\n"
            'CMD ["python", "main.py"]\n'
        )
    elif (bot_dir / "index.js").exists():
        inst = ("RUN npm install --omit=dev\n"
                if (bot_dir / "package.json").exists() else "")
        content = (
            "FROM node:20-slim\n"
            "ENV HOME=/tmp\n"
            "WORKDIR /app\nCOPY . .\n"
            f"{inst}"
            "RUN mkdir -p /app/data && chown -R 1000:1000 /app/data\n"
            "USER 1000\n"
            'CMD ["node", "index.js"]\n'
        )
    else:
        return False
    (bot_dir / "Dockerfile").write_text(content)
    return True


def run_container(i):
    ensure_network()
    docker("rm", "-f", cname(i))
    args = [
        "run", "-d", "--name", cname(i),
        "--memory", MEMORY_LIMIT, "--memory-swap", MEMORY_LIMIT,
        "--cpus", CPU_LIMIT, "--pids-limit", PIDS_LIMIT,
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--network", NETWORK, "--restart", "unless-stopped",
        "--log-driver", "json-file",
        "--log-opt", "max-size=10m", "--log-opt", "max-file=3",
        "-v", f"botdata_{i}:/app/data",
    ]
    if READ_ONLY_FS:
        args += ["--read-only", "--tmpfs", "/tmp:rw,size=64m"]
    if env_path(i).exists():
        args += ["--env-file", str(env_path(i))]
    args.append(image(i))
    return docker(*args)


def destroy_bot(uid, name, purge=True):
    i = iname(uid, name)
    docker("rm", "-f", cname(i))
    docker("rmi", image(i))
    shutil.rmtree(BASE_DIR / i, ignore_errors=True)
    env_path(i).unlink(missing_ok=True)
    if purge:
        docker("volume", "rm", f"botdata_{i}")
    with dbc() as c:
        c.execute("DELETE FROM bots WHERE owner=? AND name=?", (uid, name))


def user_row(uid):
    with dbc() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def user_bots(uid):
    with dbc() as c:
        return [r["name"] for r in c.execute(
            "SELECT name FROM bots WHERE owner=? ORDER BY name", (uid,))]


def user_sites(username):
    d = SITES_DIR / username
    if not d.is_dir():
        return []
    return sorted(p.name for p in d.iterdir()
                  if p.is_dir() and not p.name.startswith("."))


# ------------------------------------------------------------------ auth ---
def current_user():
    g.via_key = False
    key = request.headers.get("X-API-Key", "")
    if key:
        if (API_KEY and len(API_KEY) >= 16
                and hmac.compare_digest(key.encode(), API_KEY.encode())):
            with dbc() as c:
                u = c.execute("SELECT * FROM users WHERE role='admin' "
                              "AND active=1 ORDER BY id LIMIT 1").fetchone()
            g.via_key = True
            return u
        rate_fail("key:" + (request.remote_addr or "?"))
        return None
    uid = session.get("uid")
    if not uid:
        return None
    u = user_row(uid)
    if not u or not u["active"]:
        return None
    return u


def login_required(admin=False):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if rate_blocked("key:" + (request.remote_addr or "?")):
                return jsonify(error="too many failed attempts, wait a minute"), 429
            u = current_user()
            if not u:
                return jsonify(error="login required"), 401
            if admin and u["role"] != "admin":
                return jsonify(error="admin only"), 403
            if request.method not in ("GET", "HEAD") and not g.via_key:
                tok = session.get("csrf", "")
                sent = request.headers.get("X-CSRF-Token", "")
                if not tok or not hmac.compare_digest(sent.encode(), tok.encode()):
                    return jsonify(error="session expired, reload the page"), 403
            g.user = u
            return fn(*a, **kw)
        return wrapper
    return deco


def me_dict(u):
    return {
        "id": u["id"], "username": u["username"], "role": u["role"],
        "max_bots": u["max_bots"], "max_sites": u["max_sites"],
        "bots": len(user_bots(u["id"])), "sites": len(user_sites(u["username"])),
    }


def json_body():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}


def start_session(u):
    session.clear()
    session.permanent = True
    session["uid"] = u["id"]
    session["csrf"] = secrets.token_hex(16)


@app.route("/api/register", methods=["POST"])
def register():
    ip = "reg:" + (request.remote_addr or "?")
    if rate_blocked(ip):
        return jsonify(error="too many attempts, wait a minute"), 429
    d = json_body()
    username = str(d.get("username", "")).strip().lower()
    password = str(d.get("password", ""))
    code = str(d.get("invite", "")).strip()
    if not USER_RE.match(username):
        return jsonify(error="username: 3-20 chars, a-z 0-9 _ -"), 400
    if not (8 <= len(password) <= 128):
        return jsonify(error="password must be 8-128 characters"), 400
    try:
        with dbc() as c:
            n = c.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0]
            if n >= MAX_USERS:
                return jsonify(error="server is full"), 403
            if REQUIRE_INVITE:
                cur = c.execute("UPDATE invites SET used_by=-1 "
                                "WHERE code=? AND used_by IS NULL", (code,))
                if cur.rowcount != 1:
                    rate_fail(ip)
                    return jsonify(error="invalid or already used invite code"), 403
            cur = c.execute(
                "INSERT INTO users(username,pw,role,max_bots,max_sites,created)"
                " VALUES(?,?,?,?,?,?)",
                (username, generate_password_hash(password), "user",
                 DEFAULT_MAX_BOTS, DEFAULT_MAX_SITES, time.time()))
            uid = cur.lastrowid
            if REQUIRE_INVITE:
                c.execute("UPDATE invites SET used_by=? WHERE code=?", (uid, code))
    except sqlite3.IntegrityError:
        return jsonify(error="username already taken"), 409
    return jsonify(ok=True)


@app.route("/api/login", methods=["POST"])
def login():
    ip = "login:" + (request.remote_addr or "?")
    if rate_blocked(ip):
        return jsonify(error="too many attempts, wait a minute"), 429
    d = json_body()
    username = str(d.get("username", "")).strip().lower()
    password = str(d.get("password", ""))
    with dbc() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    ok = check_password_hash(u["pw"] if u else DUMMY_HASH, password)
    if not (u and ok):
        rate_fail(ip)
        return jsonify(error="wrong username or password"), 401
    if not u["active"]:
        return jsonify(error="account disabled by admin"), 403
    start_session(u)
    return jsonify(ok=True)


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify(ok=True)


@app.route("/api/me")
def me():
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return jsonify(user=me_dict(u), csrf=session.get("csrf", ""),
                   server=SERVER_NAME)


@app.route("/api/password", methods=["POST"])
@login_required()
def change_password():
    d = json_body()
    old, new = str(d.get("old", "")), str(d.get("new", ""))
    if not check_password_hash(g.user["pw"], old):
        return jsonify(error="old password is wrong"), 403
    if not (8 <= len(new) <= 128):
        return jsonify(error="new password must be 8-128 characters"), 400
    with dbc() as c:
        c.execute("UPDATE users SET pw=? WHERE id=?",
                  (generate_password_hash(new), g.user["id"]))
    return jsonify(ok=True)


# ------------------------------------------------------------------ bots ---
def reserve_bot(u, name):
    """Check limits and reserve the name atomically. Returns (error, is_new)."""
    with _quota_lock, dbc() as c:
        exists = c.execute("SELECT 1 FROM bots WHERE owner=? AND name=?",
                           (u["id"], name)).fetchone()
        if exists:
            return None, False
        mine = c.execute("SELECT COUNT(*) FROM bots WHERE owner=?",
                         (u["id"],)).fetchone()[0]
        total = c.execute("SELECT COUNT(*) FROM bots").fetchone()[0]
        if mine >= u["max_bots"]:
            return (jsonify(error=f"bot limit reached ({u['max_bots']}). "
                                  "Delete one or ask the admin."), 403), True
        if total >= MAX_TOTAL_BOTS:
            return (jsonify(error="server has no free bot slots right now"), 503), True
        c.execute("INSERT INTO bots(owner,name,created) VALUES(?,?,?)",
                  (u["id"], name, time.time()))
    return None, True


def owned_bot_or_404(name):
    if not valid_name(name):
        return jsonify(error="bad name"), 400
    with dbc() as c:
        ok = c.execute("SELECT 1 FROM bots WHERE owner=? AND name=?",
                       (g.user["id"], name)).fetchone()
    if not ok:
        return jsonify(error="bot not found"), 404
    return None


@app.route("/api/bots")
@login_required()
def bots_list():
    uid = g.user["id"]
    ok, out = docker("ps", "-a", "--filter", f"name=^bot_u{uid}-",
                     "--format", "{{.Names}}|{{.Status}}")
    st = {}
    if ok:
        for line in out.splitlines():
            if "|" in line:
                n, s = line.split("|", 1)
                st[n.removeprefix(f"bot_u{uid}-")] = s
    bots = [{"name": n, "status": st.get(n, "not running" if ok else "docker is off")}
            for n in user_bots(uid)]
    return jsonify(bots=bots, docker_ok=ok)


@app.route("/api/bots/deploy", methods=["POST"])
@login_required()
def bot_deploy():
    u = g.user
    name = request.form.get("name", "").strip()
    f = request.files.get("file")
    if not valid_name(name) or not f:
        return jsonify(error="need valid name (a-z, 0-9, _-, max 20) and zip file"), 400
    env_text = request.form.get("env")
    if env_text:
        try:
            env_text = parse_env(env_text)
        except ValueError as e:
            return jsonify(error=str(e)), 400
    else:
        env_text = None
    if shutil.disk_usage(ROOT).free < MIN_FREE_GB * 2**30:
        return jsonify(error="server disk is almost full, tell the admin"), 503

    err, is_new = reserve_bot(u, name)
    if err:
        return err
    i = iname(u["id"], name)

    def fail(resp):
        if is_new:
            destroy_bot(u["id"], name)
        return resp

    try:
        with bot_lock(i):
            bot_dir = BASE_DIR / i
            if bot_dir.exists():
                shutil.rmtree(bot_dir)
            bot_dir.mkdir(parents=True)
            zip_path = BASE_DIR / f".{i}.upload.zip"
            f.save(zip_path)
            try:
                safe_extract(zip_path, bot_dir)
                flatten_single_folder(bot_dir)
            except (zipfile.BadZipFile, ValueError) as e:
                shutil.rmtree(bot_dir, ignore_errors=True)
                return fail((jsonify(error=str(e)), 400))
            finally:
                zip_path.unlink(missing_ok=True)

            if not write_dockerfile(bot_dir):
                shutil.rmtree(bot_dir, ignore_errors=True)
                return fail((jsonify(
                    error="main.py (Python) or index.js (Node) not found in zip root"), 400))

            if not _build_slots.acquire(timeout=120):
                shutil.rmtree(bot_dir, ignore_errors=True)
                return fail((jsonify(
                    error="server is building other bots, try again in a minute"), 503))
            try:
                ok, out = docker("build", "-t", image(i), str(bot_dir),
                                 timeout=BUILD_TIMEOUT)
            finally:
                _build_slots.release()
            if not ok:
                shutil.rmtree(bot_dir, ignore_errors=True)
                if is_new:
                    docker("rmi", image(i))
                return fail((jsonify(error="build failed", details=out[-1500:]), 500))

            if env_text is not None:
                env_path(i).write_text(env_text)
                try:
                    env_path(i).chmod(0o600)
                except OSError:
                    pass
            ok, out = run_container(i)
            return jsonify(ok=ok, message=out if not ok else "bot deployed and started"), \
                (200 if ok else 500)
    except Busy:
        if is_new:
            with dbc() as c:
                c.execute("DELETE FROM bots WHERE owner=? AND name=?", (u["id"], name))
        raise


@app.route("/api/bots/<name>/<action>", methods=["POST"])
@login_required()
def bot_action(name, action):
    if action not in ("start", "stop", "restart"):
        abort(404)
    err = owned_bot_or_404(name)
    if err:
        return err
    i = iname(g.user["id"], name)
    with bot_lock(i):
        ok, out = docker(action, cname(i))
    return jsonify(ok=ok, message=out), (200 if ok else 500)


@app.route("/api/bots/<name>", methods=["DELETE"])
@login_required()
def bot_delete(name):
    err = owned_bot_or_404(name)
    if err:
        return err
    purge = request.args.get("purge_data", "").lower() in ("1", "true", "yes")
    i = iname(g.user["id"], name)
    with bot_lock(i):
        destroy_bot(g.user["id"], name, purge=purge)
    return jsonify(ok=True, data_purged=purge)


@app.route("/api/bots/<name>/logs")
@login_required()
def bot_logs(name):
    err = owned_bot_or_404(name)
    if err:
        return err
    try:
        tail = max(1, min(int(request.args.get("tail", "100")), 1000))
    except ValueError:
        tail = 100
    ok, out = docker("logs", "--tail", str(tail), cname(iname(g.user["id"], name)))
    return jsonify(ok=ok, logs=out)


@app.route("/api/bots/<name>/env", methods=["GET", "POST"])
@login_required()
def bot_env(name):
    err = owned_bot_or_404(name)
    if err:
        return err
    i = iname(g.user["id"], name)
    if request.method == "GET":
        keys = []
        if env_path(i).exists():
            keys = [l.split("=", 1)[0] for l in env_path(i).read_text().splitlines()]
        return jsonify(keys=keys)

    d = request.get_json(silent=True)
    text = ("\n".join(f"{k}={v}" for k, v in d.items())
            if isinstance(d, dict) else request.get_data(as_text=True))
    try:
        text = parse_env(text)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    with bot_lock(i):
        ok, _ = docker("image", "inspect", image(i))
        if not ok:
            return jsonify(error="bot image not found, deploy it first"), 404
        env_path(i).write_text(text)
        try:
            env_path(i).chmod(0o600)
        except OSError:
            pass
        ok, out = run_container(i)
    return jsonify(ok=ok, message=out if not ok else "env saved, bot restarted")


# ----------------------------------------------------------------- sites ---
@app.route("/api/sites")
@login_required()
def sites_list():
    un = g.user["username"]
    return jsonify(sites=[{"name": n, "url": f"/s/{un}/{n}/"} for n in user_sites(un)])


@app.route("/api/sites/deploy", methods=["POST"])
@login_required()
def site_deploy():
    u = g.user
    name = request.form.get("name", "").strip()
    f = request.files.get("file")
    if not valid_name(name) or not f:
        return jsonify(error="need valid name (a-z, 0-9, _-, max 20) and zip file"), 400
    mine = user_sites(u["username"])
    if name not in mine and len(mine) >= u["max_sites"]:
        return jsonify(error=f"site limit reached ({u['max_sites']})"), 403
    if shutil.disk_usage(ROOT).free < MIN_FREE_GB * 2**30:
        return jsonify(error="server disk is almost full, tell the admin"), 503

    udir = SITES_DIR / u["username"]
    udir.mkdir(exist_ok=True)
    with bot_lock(f"site_{u['id']}_{name}"):
        tmp = udir / f".{name}.new"
        zip_path = udir / f".{name}.upload.zip"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir()
        f.save(zip_path)
        try:
            safe_extract(zip_path, tmp, MAX_SITE_UNZIPPED_MB)
            flatten_single_folder(tmp)
            if not (tmp / "index.html").exists():
                raise ValueError("index.html not found in zip (put it in the root)")
        except (zipfile.BadZipFile, ValueError) as e:
            shutil.rmtree(tmp, ignore_errors=True)
            return jsonify(error=str(e)), 400
        finally:
            zip_path.unlink(missing_ok=True)
        final, old = udir / name, udir / f".{name}.old"
        shutil.rmtree(old, ignore_errors=True)
        if final.exists():
            final.rename(old)
        tmp.rename(final)
        shutil.rmtree(old, ignore_errors=True)
    return jsonify(ok=True, url=f"/s/{u['username']}/{name}/")


@app.route("/api/sites/<name>", methods=["DELETE"])
@login_required()
def site_delete(name):
    if not valid_name(name):
        return jsonify(error="bad name"), 400
    with bot_lock(f"site_{g.user['id']}_{name}"):
        shutil.rmtree(SITES_DIR / g.user["username"] / name, ignore_errors=True)
    return jsonify(ok=True)


@app.route("/s/<username>/<name>")
def site_redirect(username, name):
    return redirect(f"/s/{username}/{name}/")


@app.route("/s/<username>/<name>/", defaults={"path": ""})
@app.route("/s/<username>/<name>/<path:path>")
def site_serve(username, name, path):
    """Public. Traversal-safe. Served in a CSP sandbox (see after_request)."""
    if not USER_RE.match(username) or not valid_name(name):
        abort(404)
    root = SITES_DIR / username / name
    if not root.is_dir():
        abort(404)
    rr = root.resolve()
    target = (root / path).resolve()
    if target != rr and rr not in target.parents:
        abort(404)
    if target.is_dir():
        path = (path.rstrip("/") + "/index.html").lstrip("/")
    if not (root / path).is_file():
        if (root / "404.html").is_file():
            return send_from_directory(root, "404.html"), 404
        abort(404)
    return send_from_directory(root, path)


@app.after_request
def _headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.path.startswith("/s/"):
        # Hosted sites run in an opaque origin: their JavaScript can NOT use the
        # dashboard login cookie or call the API as the visitor.
        resp.headers["Content-Security-Policy"] = (
            "sandbox allow-scripts allow-forms allow-popups allow-modals "
            "allow-downloads allow-pointer-lock")
    else:
        resp.headers.setdefault("X-Frame-Options", "DENY")
    return resp


# ----------------------------------------------------------------- admin ---
@app.route("/api/admin/users")
@login_required(admin=True)
def admin_users():
    with dbc() as c:
        rows = c.execute("SELECT * FROM users ORDER BY id").fetchall()
        counts = {r["owner"]: r["n"] for r in c.execute(
            "SELECT owner, COUNT(*) n FROM bots GROUP BY owner")}
    out = [{"id": r["id"], "username": r["username"], "role": r["role"],
            "active": bool(r["active"]), "max_bots": r["max_bots"],
            "max_sites": r["max_sites"], "bots": counts.get(r["id"], 0),
            "sites": len(user_sites(r["username"]))} for r in rows]
    return jsonify(users=out, max_users=MAX_USERS)


@app.route("/api/admin/invites", methods=["GET", "POST"])
@login_required(admin=True)
def admin_invites():
    if request.method == "POST":
        try:
            n = max(1, min(int(json_body().get("count", 1)), 20))
        except (TypeError, ValueError):
            n = 1
        with dbc() as c:
            for _ in range(n):
                c.execute("INSERT INTO invites(code,created) VALUES(?,?)",
                          (secrets.token_urlsafe(9), time.time()))
    with dbc() as c:
        codes = [r["code"] for r in c.execute(
            "SELECT code FROM invites WHERE used_by IS NULL ORDER BY created DESC")]
    return jsonify(invites=codes)


def _target_user(uid):
    u = user_row(uid)
    if not u:
        return None, (jsonify(error="user not found"), 404)
    if u["role"] == "admin":
        return None, (jsonify(error="cannot change the admin account here"), 400)
    return u, None


@app.route("/api/admin/users/<int:uid>/active", methods=["POST"])
@login_required(admin=True)
def admin_set_active(uid):
    u, err = _target_user(uid)
    if err:
        return err
    active = 1 if json_body().get("active") else 0
    with dbc() as c:
        c.execute("UPDATE users SET active=? WHERE id=?", (active, uid))
    if not active:
        for n in user_bots(uid):
            docker("stop", cname(iname(uid, n)))
    return jsonify(ok=True, active=bool(active))


@app.route("/api/admin/users/<int:uid>/limits", methods=["POST"])
@login_required(admin=True)
def admin_set_limits(uid):
    u, err = _target_user(uid)
    if err:
        return err
    d = json_body()
    try:
        mb = max(0, min(int(d.get("max_bots")), 20))
        ms = max(0, min(int(d.get("max_sites")), 50))
    except (TypeError, ValueError):
        return jsonify(error="max_bots and max_sites must be numbers"), 400
    with dbc() as c:
        c.execute("UPDATE users SET max_bots=?, max_sites=? WHERE id=?", (mb, ms, uid))
    return jsonify(ok=True)


@app.route("/api/admin/users/<int:uid>/password", methods=["POST"])
@login_required(admin=True)
def admin_reset_password(uid):
    u, err = _target_user(uid)
    if err:
        return err
    pw = str(json_body().get("password", ""))
    if not (8 <= len(pw) <= 128):
        return jsonify(error="password must be 8-128 characters"), 400
    with dbc() as c:
        c.execute("UPDATE users SET pw=? WHERE id=?", (generate_password_hash(pw), uid))
    return jsonify(ok=True)


@app.route("/api/admin/users/<int:uid>", methods=["DELETE"])
@login_required(admin=True)
def admin_delete_user(uid):
    u, err = _target_user(uid)
    if err:
        return err
    for n in user_bots(uid):
        destroy_bot(uid, n, purge=True)
    shutil.rmtree(SITES_DIR / u["username"], ignore_errors=True)
    with dbc() as c:
        c.execute("DELETE FROM users WHERE id=?", (uid,))
    return jsonify(ok=True)


@app.route("/api/admin/bots")
@login_required(admin=True)
def admin_bots():
    ok, out = docker("ps", "-a", "--filter", "name=^bot_u",
                     "--format", "{{.Names}}|{{.Status}}")
    st = {}
    if ok:
        for line in out.splitlines():
            if "|" in line:
                n, s = line.split("|", 1)
                st[n.removeprefix("bot_")] = s
    with dbc() as c:
        rows = c.execute("SELECT b.owner, b.name, u.username FROM bots b "
                         "JOIN users u ON u.id=b.owner ORDER BY u.username, b.name").fetchall()
    return jsonify(bots=[{"owner": r["username"], "name": r["name"],
                          "status": st.get(iname(r["owner"], r["name"]), "not running")}
                         for r in rows])


@app.route("/api/admin/status")
@login_required(admin=True)
def admin_status():
    total, used, free = shutil.disk_usage(ROOT)
    mem = {}
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                k, v = line.split(":", 1)
                mem[k] = int(v.split()[0])
    except OSError:
        try:
            import psutil
            vm = psutil.virtual_memory()
            mem = {"MemTotal": vm.total // 1024, "MemAvailable": vm.available // 1024}
        except ImportError:
            pass
    try:
        load = os.getloadavg()
    except (OSError, AttributeError):
        load = None
    ok, stats = docker("stats", "--no-stream", "--format",
                       "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}")
    running = []
    for line in stats.splitlines():
        if line.startswith("bot_") and line.count("|") == 2:
            n, c_, m = line.split("|")
            running.append({"name": n[4:], "cpu": c_, "ram": m})
    with dbc() as c:
        nbots = c.execute("SELECT COUNT(*) FROM bots").fetchone()[0]
        nusers = c.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0]
    return jsonify(
        docker_ok=ok, users=f"{nusers}/{MAX_USERS}", bots=f"{nbots}/{MAX_TOTAL_BOTS}",
        disk_gb={"total": total // 2**30, "used": used // 2**30, "free": free // 2**30},
        ram_mb={"total": mem.get("MemTotal", 0) // 1024,
                "available": mem.get("MemAvailable", 0) // 1024},
        load_avg=load, running_bots=running)


@app.route("/health")
def health():
    ok, _ = docker("info", "--format", "{{.ServerVersion}}")
    return jsonify(server=SERVER_NAME, status="up", docker=ok)


# ------------------------------------------------------------- dashboard ---
DASHBOARD = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__NAME__</title>
<style>
:root{--bg:#10142a;--fg:#e8ebff;--card:#191f3d;--ac:#7c8cff;--line:#303a68}
*{box-sizing:border-box}
body{margin:0 auto;padding:16px;font:15px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:820px}
h1{font-size:30px;letter-spacing:2px;margin:4px 0}h2{font-size:18px;margin:20px 0 8px}
.card{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--ac);padding:14px;border-radius:10px;margin-bottom:10px}
input,textarea,button{font:inherit;padding:9px 12px;border-radius:6px;border:1px solid var(--line);background:var(--bg);color:var(--fg);max-width:100%}
input[type=text],input[type=password],textarea{width:100%;margin-bottom:8px}
button{background:var(--ac);color:#10142a;border:0;margin:3px 3px 0 0;cursor:pointer}
button.red{background:#ff6b81}button.gray{background:#969ecb}a{color:var(--ac)}
pre{white-space:pre-wrap;word-break:break-all;font:13px Consolas,monospace;margin:0;background:#05060f;color:#9dffcb;padding:10px;border-radius:6px}
.row{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px}
.small{font-size:13px;opacity:.8}
.hide{display:none}
</style></head><body>
<div class="row"><h1>__NAME__</h1><div id="who" class="small"></div></div>
<div id="msg" class="small" style="min-height:1.2em;margin:6px 0"></div>

<div id="auth">
 <div class="card">
  <b>Login</b><br><br>
  <input id="lu" type="text" placeholder="username" autocapitalize="none">
  <input id="lp" type="password" placeholder="password">
  <button onclick="login()">Login</button>
 </div>
 <div class="card">
  <b>New account</b> <span class="small">(needs an invite code from the admin)</span><br><br>
  <input id="ru" type="text" placeholder="choose username (a-z 0-9 _ -)" autocapitalize="none">
  <input id="rp" type="password" placeholder="password (min 8 chars)">
  <input id="ri" type="text" placeholder="invite code" autocapitalize="none">
  <button onclick="registerUser()">Create account</button>
 </div>
</div>

<div id="app" class="hide">
 <div><button class="gray" onclick="logout()">Logout</button>
  <button class="gray" onclick="chpw()">Change password</button></div>

 <h2>My bots <span id="bq" class="small"></span></h2><div id="bots"></div>
 <div class="card"><b>Deploy a bot</b>
  <div class="small">.zip with main.py (Python) or index.js (Node) in the root</div><br>
  <input id="bname" type="text" placeholder="bot name (a-z 0-9 _ -)" autocapitalize="none">
  <input id="bfile" type="file" accept=".zip"><br><br>
  <textarea id="benv" rows="3" placeholder="Env (optional), one per line:&#10;TOKEN=123:abc"></textarea>
  <button onclick="deployBot()">Deploy / Update bot</button></div>
 <div class="card"><b>Change env of a bot</b> <span class="small">(replaces all, restarts)</span><br><br>
  <input id="ename" type="text" placeholder="bot name" autocapitalize="none">
  <textarea id="etext" rows="3" placeholder="TOKEN=123:abc"></textarea>
  <button onclick="setEnv()">Save env</button></div>

 <h2>My websites <span id="sq" class="small"></span></h2><div id="sites"></div>
 <div class="card"><b>Deploy a website</b> <span class="small">(.zip with index.html in the root)</span><br><br>
  <input id="sname" type="text" placeholder="site name" autocapitalize="none">
  <input id="sfile" type="file" accept=".zip"><br>
  <button onclick="deploySite()">Deploy / Update site</button></div>

 <div id="admin" class="hide">
  <h2>Admin</h2>
  <div class="card"><b>Invite codes</b><br>
   <button onclick="makeInvites(1)">New code</button>
   <button onclick="makeInvites(5)">5 codes</button>
   <pre id="inv"></pre></div>
  <div class="card"><b>Users <span id="uc" class="small"></span></b><div id="users"></div></div>
  <div class="card"><b>All bots</b><div id="allbots"></div></div>
  <div class="card"><b>Server</b><pre id="stat">-</pre></div>
 </div>
 <div class="card"><b>Output</b><pre id="out">-</pre></div>
</div>

<script>
let CSRF="",ME=null;
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
function say(t,bad){const m=$("msg");m.textContent=t;m.style.color=bad?"#dc2626":""}
async function api(path,opt={}){
  opt.headers=Object.assign({"X-CSRF-Token":CSRF},opt.headers||{});
  opt.credentials="same-origin";
  const r=await fetch(path,opt);let j={};
  try{j=await r.json()}catch(e){}
  if(!r.ok)throw new Error(j.error||("HTTP "+r.status));
  return j;
}
const post=(p,o)=>api(p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(o||{})});
async function guard(fn){try{await fn()}catch(e){say(e.message,true)}}

async function boot(){
  try{
    const j=await api("/api/me");CSRF=j.csrf;ME=j.user;
    $("auth").classList.add("hide");$("app").classList.remove("hide");
    $("who").textContent=ME.username+(ME.role==="admin"?" (admin)":"");
    if(ME.role==="admin")$("admin").classList.remove("hide");
    await refresh();
  }catch(e){$("auth").classList.remove("hide");$("app").classList.add("hide");$("who").textContent=""}
}
async function refresh(){
  await guard(async()=>{
    const me=(await api("/api/me")).user;ME=me;
    $("bq").textContent=me.bots+"/"+me.max_bots;$("sq").textContent=me.sites+"/"+me.max_sites;
    const b=await api("/api/bots");
    $("bots").innerHTML=b.bots.map(x=>`<div class="card"><b>${esc(x.name)}</b> <span class="small">${esc(x.status)}</span><br>
     <button onclick="act('start','${esc(x.name)}')">Start</button>
     <button onclick="act('stop','${esc(x.name)}')">Stop</button>
     <button onclick="act('restart','${esc(x.name)}')">Restart</button>
     <button class="gray" onclick="logs('${esc(x.name)}')">Logs</button>
     <button class="gray" onclick="envKeys('${esc(x.name)}')">Env</button>
     <button class="red" onclick="delBot('${esc(x.name)}')">Delete</button></div>`).join("")
     ||"<div class='card small'>No bots yet</div>";
    const s=await api("/api/sites");
    $("sites").innerHTML=s.sites.map(x=>`<div class="card row"><a href="${esc(x.url)}" target="_blank">${esc(x.url)}</a>
     <button class="red" onclick="delSite('${esc(x.name)}')">Delete</button></div>`).join("")
     ||"<div class='card small'>No websites yet</div>";
    if(ME.role==="admin")await loadAdmin();
  });
}
async function loadAdmin(){
  const u=await api("/api/admin/users");
  $("uc").textContent="("+u.users.filter(x=>x.role==="user").length+"/"+u.max_users+")";
  $("users").innerHTML=u.users.filter(x=>x.role==="user").map(x=>`<div class="card"><b>${esc(x.username)}</b>
   <span class="small">${x.active?"active":"DISABLED"} - bots ${x.bots}/${x.max_bots}, sites ${x.sites}/${x.max_sites}</span><br>
   <button onclick="setActive(${x.id},${!x.active})">${x.active?"Disable":"Enable"}</button>
   <button class="gray" onclick="setLimits(${x.id},${x.max_bots},${x.max_sites})">Limits</button>
   <button class="gray" onclick="resetPw(${x.id})">Reset pw</button>
   <button class="red" onclick="delUser(${x.id},'${esc(x.username)}')">Delete</button></div>`).join("")
   ||"<div class='small'>No users yet</div>";
  const i=await api("/api/admin/invites");$("inv").textContent=i.invites.join("\n")||"(no unused codes)";
  const ab=await api("/api/admin/bots");
  $("allbots").innerHTML=ab.bots.map(x=>`<div class="small">${esc(x.owner)} / ${esc(x.name)} - ${esc(x.status)}</div>`).join("")||"<div class='small'>none</div>";
  const st=await api("/api/admin/status");$("stat").textContent=JSON.stringify(st,null,1);
}

function login(){guard(async()=>{await post("/api/login",{username:$("lu").value,password:$("lp").value});$("lp").value="";say("");await boot()})}
function registerUser(){guard(async()=>{await post("/api/register",{username:$("ru").value,password:$("rp").value,invite:$("ri").value});
  say("Account created, now login above");$("lu").value=$("ru").value;$("rp").value="";$("ri").value=""})}
function logout(){guard(async()=>{await post("/api/logout");CSRF="";await boot();say("Logged out")})}
function chpw(){const o=prompt("Old password");if(!o)return;const n=prompt("New password (min 8)");if(!n)return;
  guard(async()=>{await post("/api/password",{old:o,new:n});say("Password changed")})}

function upload(path,nid,fid,eid){guard(async()=>{
  const f=$(fid).files[0];if(!f){say("Select a .zip file",true);return}
  const fd=new FormData();fd.append("name",$(nid).value);fd.append("file",f);
  if(eid&&$(eid).value)fd.append("env",$(eid).value);
  say("Uploading... (bots can take a minute to build)");
  const j=await api(path,{method:"POST",body:fd});
  say("Done");$("out").textContent=JSON.stringify(j,null,1);await refresh()})}
const deployBot=()=>upload("/api/bots/deploy","bname","bfile","benv");
const deploySite=()=>upload("/api/sites/deploy","sname","sfile");
function act(a,n){guard(async()=>{const j=await post("/api/bots/"+n+"/"+a);say(a+": ok");await refresh()})}
function logs(n){guard(async()=>{const j=await api("/api/bots/"+n+"/logs?tail=100");$("out").textContent=j.logs||"(empty)";say("Logs of "+n)})}
function envKeys(n){guard(async()=>{const j=await api("/api/bots/"+n+"/env");$("ename").value=n;
  $("out").textContent="Env variables set: "+(j.keys.join(", ")||"none")})}
function setEnv(){guard(async()=>{const n=$("ename").value;
  const j=await api("/api/bots/"+n+"/env",{method:"POST",headers:{"Content-Type":"text/plain"},body:$("etext").value});
  $("etext").value="";say(j.message);await refresh()})}
function delBot(n){if(!confirm("Delete bot "+n+" and its data?"))return;
  guard(async()=>{await api("/api/bots/"+n+"?purge_data=true",{method:"DELETE"});await refresh()})}
function delSite(n){if(!confirm("Delete site "+n+"?"))return;
  guard(async()=>{await api("/api/sites/"+n,{method:"DELETE"});await refresh()})}
function makeInvites(n){guard(async()=>{await post("/api/admin/invites",{count:n});await loadAdmin()})}
function setActive(id,a){guard(async()=>{await post("/api/admin/users/"+id+"/active",{active:a});await loadAdmin()})}
function setLimits(id,b,s){const v=prompt("max_bots,max_sites",b+","+s);if(!v)return;const p=v.split(",");
  guard(async()=>{await post("/api/admin/users/"+id+"/limits",{max_bots:p[0],max_sites:p[1]});await loadAdmin()})}
function resetPw(id){const p=prompt("New password for this user (min 8)");if(!p)return;
  guard(async()=>{await post("/api/admin/users/"+id+"/password",{password:p});say("Password reset")})}
function delUser(id,n){if(!confirm("Delete user "+n+" with all bots and sites?"))return;
  guard(async()=>{await api("/api/admin/users/"+id,{method:"DELETE"});await loadAdmin()})}
boot();
</script></body></html>"""


@app.route("/")
def dashboard():
    return Response(DASHBOARD.replace("__NAME__", html.escape(SERVER_NAME)),
                    mimetype="text/html")


# ------------------------------------------------------------------ main ---
init_db()
if API_KEY and len(API_KEY) < 16:
    print("WARNING: API_KEY is shorter than 16 characters and will be ignored.")
ensure_network()

if __name__ == "__main__":
    print(f"\n  {SERVER_NAME} running -> http://localhost:{PORT}/\n")
    try:
        from waitress import serve
    except ImportError:
        print("(tip: pip install waitress  for a faster production server)\n")
        app.run(host=HOST, port=PORT, threaded=True)
    else:
        serve(app, host=HOST, port=PORT, threads=16,
              max_request_body_size=MAX_UPLOAD_MB * 1024 * 1024 + 1024 * 1024)
