"""Barangay Profiling — Python port (Flask + SQLite).

A working local version of the barangay records system: residents, households,
blotter records and document requests. Run with:  python app.py
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from pathlib import Path

from flask import (Flask, abort, g, redirect, render_template, request,
                   send_from_directory, session, url_for)

import auth as A

BASE = Path(__file__).parent
DB = BASE / "brgy.db"
UPLOADS = BASE / "uploads" / "residents"
PHOTO_TYPES = {"jpg", "jpeg", "png", "gif"}   # same list as pages/resident_add.php
MAX_PHOTO = 10 * 1024 * 1024                  # 10MB, as the PHP allows

DOC_TYPES = [
    "Barangay Clearance",
    "Business Clearance",
    "Barangay Permit",
    "Certificate of Residency",
    "Certificate of Indigency",
    "Certification of Good Moral",
    "Affidavit of Solo Parent",
    "Animal Travel Pass",
]
STATUS_FLOW = {"Pending": "Processing", "Processing": "Released"}
CIVIL_STATUSES = ["Single", "Married", "Widowed", "Separated"]

app = Flask(__name__)


def _secret_key():
    """The key that signs session cookies. Anyone holding it can forge a
    session for any account, so it must never be a constant in the source.

    Taken from BRGY_SECRET_KEY when set; otherwise a random key is generated
    once and kept in .secret_key beside the app, which is git-ignored. Losing
    or rotating it just signs everyone out, which is the correct behaviour.
    """
    env = os.environ.get("BRGY_SECRET_KEY")
    if env:
        return env
    f = BASE / ".secret_key"
    if not f.exists():
        f.write_text(secrets.token_urlsafe(48))
        try:
            f.chmod(0o600)
        except OSError:
            pass
    return f.read_text().strip()


app.secret_key = _secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # not readable from JavaScript
    SESSION_COOKIE_SAMESITE="Lax",  # not sent on a cross-site POST
    # Set BRGY_HTTPS=1 when this is served over HTTPS, so the cookie is
    # never sent in the clear. Left off for the local http:// copy.
    SESSION_COOKIE_SECURE=os.environ.get("BRGY_HTTPS") == "1",
)


# ------------------------------------------------------------------- CSRF
# The PHP calls require_csrf() on every form and csrf_verify_get() on its
# action links. This is the same guard: a per-session token in every POST,
# checked before the view runs, plus an Origin/Referer check as a second line
# so a forged cross-site POST is refused even if a token ever leaked.
CSRF_EXEMPT = set()          # nothing is exempt; kept so the list is explicit


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.context_processor
def inject_csrf():
    from markupsafe import Markup
    return {"csrf_token": csrf_token,
            "csrf_input": lambda: Markup(
                '<input type="hidden" name="_csrf" value="%s">' % csrf_token())}


def same_origin(req):
    """True when the request plainly came from this site. A browser always
    sends Origin on a cross-site POST, so a missing Origin falls back to
    Referer, and a request with neither is refused."""
    here = req.host_url.rstrip("/")
    origin = req.headers.get("Origin")
    if origin:
        return origin.rstrip("/") == here
    ref = req.headers.get("Referer")
    return bool(ref) and ref.startswith(here)


@app.before_request
def check_csrf():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    if request.endpoint in CSRF_EXEMPT:
        return
    if not same_origin(request):
        A.log_access(db(), "csrf_cross_origin:" + (request.path or ""),
                     "request", None, "denied")
        abort(403, "This request did not come from the application.")
    sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token", "")
    if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
        A.log_access(db(), "csrf_bad_token:" + (request.path or ""),
                     "request", None, "denied")
        abort(403, "Your session has expired. Please reload the page and try again.")


@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = db().execute(
            "SELECT * FROM users WHERE id = ? AND deleted_at IS NULL AND status = 'active'",
            (uid,)).fetchone()


def auth_page(template, heading, sub="", **kw):
    """Render one of the signed-out pages inside the shared brand frame."""
    row = db().execute("SELECT municipality FROM barangay ORDER BY id LIMIT 1").fetchone()
    return render_template(template, auth_heading=heading, auth_sub=sub,
                           place=row["municipality"] if row else "Barangay",
                           year=date.today().year,
                           theme_boot=theme_boot_script(0), **kw)


# Sign-in throttling, as login_is_throttled() / login_record_failure() do it
# in the PHP. Failures are counted per username and per IP over a window; past
# the limit the account is refused for a few minutes. Successful sign-in
# clears the count.
REGISTER_MAX = 3                        # per address, per window
REGISTER_WINDOW = timedelta(hours=1)
_register_hits = {}

LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = timedelta(minutes=15)
_login_fails = {}       # key -> [datetime, ...]


def client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() if fwd else request.remote_addr) or "?"


def login_is_throttled(username):
    now = datetime.now()
    for key in (("u", username.lower()), ("ip", client_ip())):
        hits = [t for t in _login_fails.get(key, []) if now - t < LOGIN_WINDOW]
        _login_fails[key] = hits
        if len(hits) >= LOGIN_MAX_FAILS:
            return True
    return False


def login_record_failure(username):
    now = datetime.now()
    for key in (("u", username.lower()), ("ip", client_ip())):
        _login_fails.setdefault(key, []).append(now)
    # the username tried and where from, never the password
    A.log_access(db(), "login_failed:%s from %s" % (username[:40], client_ip()),
                 "auth", None, "denied")


def login_clear_failures(username):
    _login_fails.pop(("u", username.lower()), None)
    _login_fails.pop(("ip", client_ip()), None)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        if not name or not pw:
            return auth_page("login.html", "Sign in",
                             "Enter your account credentials to continue.",
                             error="Please complete all required fields.",
                             registered=False, reset_done=False)
        if login_is_throttled(name):
            A.log_access(db(), "login_throttled:%s from %s" % (name[:40], client_ip()),
                         "auth", None, "denied")
            return auth_page("login.html", "Sign in",
                             "Enter your account credentials to continue.",
                             error="Too many failed sign-in attempts. Please wait a"
                                   " few minutes and try again.",
                             registered=False, reset_done=False)
        u = db().execute(
            "SELECT * FROM users WHERE username = ? AND deleted_at IS NULL",
            (name,)).fetchone()
        if u and A.verify_password(pw, u["password"]):
            login_clear_failures(name)
            if u["status"] != "active":
                error = {
                    "pending": "Your account is still awaiting approval by your"
                               " barangay secretary.",
                    "rejected": "This registration was not approved. Please"
                                " contact your barangay secretary.",
                    "suspended": "This account is suspended. Please contact the"
                                 " administrator.",
                }.get(u["status"], "This account is not active.")
            else:
                keep = session.get("csrf")
                session.clear()
                if keep:
                    session["csrf"] = keep
                session["uid"] = u["id"]
                g.user = u
                A.log_access(db(), "login", "auth", u["id"])
                home = "my_dashboard" if u["role"] == "resident" else "dashboard"
                return redirect(request.args.get("next") or url_for(home))
        else:
            login_record_failure(name)
            error = "Invalid username or password."
    return auth_page("login.html", "Sign in",
                     "Enter your account credentials to continue.", error=error,
                     registered="registered" in request.args,
                     reset_done="reset" in request.args)


@app.route("/register", methods=["GET", "POST"])
def register():
    """Resident self-registration, as auth/register.php does it: the account is
    created with status 'pending' and a resident record linked to it, then it
    waits for the barangay secretary to approve it on Resident Accounts."""
    c = db()
    if A.current_user():
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        # self-registration writes a resident row as well as an account, so it
        # is rate-limited per address: without this it is an open write into
        # the barangay's own records
        now = datetime.now()
        hits = [t for t in _register_hits.get(client_ip(), [])
                if now - t < REGISTER_WINDOW]
        _register_hits[client_ip()] = hits
        if len(hits) >= REGISTER_MAX:
            A.log_access(c, "register_throttled from " + client_ip(),
                         "auth", None, "denied")
            return auth_page(
                "register.html", "Create account",
                "Register a resident account. It will be reviewed by your barangay"
                " secretary before you can sign in.",
                error="Too many registrations from this connection. Please try"
                      " again later.",
                barangays=c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall())
        _register_hits[client_ip()].append(now)
        f = request.form
        bid = f.get("barangay_id", type=int)
        last, first = f.get("last_name", "").strip(), f.get("first_name", "").strip()
        username = f.get("username", "").strip()
        email = f.get("email", "").strip() or None
        pw, confirm = f.get("password", ""), f.get("confirm_password", "")
        if not (bid and last and first and username and pw):
            error = "Please complete all required fields."
        elif len(pw) < 8:
            error = "Password must be at least 8 characters."
        elif pw != confirm:
            error = "The two passwords do not match."
        elif c.execute("SELECT 1 FROM users WHERE username = ? AND deleted_at IS NULL",
                       (username,)).fetchone():
            error = "That username is already taken. Please choose another."
        elif email and c.execute("SELECT 1 FROM users WHERE email = ? AND deleted_at IS NULL",
                                 (email,)).fetchone():
            error = "That email address is already in use."
        else:
            now = datetime.now().isoformat(timespec="seconds")
            # a resident record to link the account to, so require_role() lets
            # the account in once it is approved
            cur = c.execute(
                """INSERT INTO resident (first_name, middle_name, last_name, suffix,
                   birthdate, sex, civil_status, barangay_id, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (first, f.get("middle_name", "").strip() or None, last,
                 f.get("suffix", "").strip() or None, date.today().isoformat(),
                 "M", "Single", bid, date.today().isoformat()))
            c.execute(
                """INSERT INTO users (username, email, password, full_name, role,
                   barangay_id, resident_id, status, created_at)
                   VALUES (?,?,?,?,'resident',?,?,'pending',?)""",
                (username, email, A.hash_password(pw), f"{first} {last}",
                 bid, cur.lastrowid, now))
            c.commit()
            return redirect(url_for("login", registered=1))
    return auth_page(
        "register.html", "Create account",
        "Register a resident account. It will be reviewed by your barangay"
        " secretary before you can sign in.", error=error,
        barangays=c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall())


@app.route("/forgot-password")
def forgot_password():
    return auth_page("forgot_password.html", "Forgot password",
                     "How to get a reset link for this copy.")


@app.route("/logout", methods=["POST"])
def logout():
    if A.current_user():
        A.log_access(db(), "logout", "auth")
    session.clear()
    return redirect(url_for("login"))


# Columns added after the first release. Each one is added to an existing
# brgy.db on startup if it is not there yet, so a copy seeded before these
# existed keeps its data instead of needing a reseed.
LATER_COLUMNS = [
    ("resident", "employment_status", "TEXT NOT NULL DEFAULT ''"),
    ("resident", "is_ofw", "INTEGER NOT NULL DEFAULT 0"),
    ("resident", "is_solo_parent", "INTEGER NOT NULL DEFAULT 0"),
    ("resident", "citizenship", "TEXT NOT NULL DEFAULT 'Filipino'"),
    ("resident", "family_no", "TEXT NOT NULL DEFAULT ''"),
]


def migrate(conn):
    """Add any missing later columns. Safe to run on every start."""
    for table, column, decl in LATER_COLUMNS:
        have = {r[1] for r in conn.execute(
            "PRAGMA table_info(%s)" % table).fetchall()}
        if column not in have:
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s"
                         % (table, column, decl))
    conn.commit()


_migrated = False


def db():
    global _migrated
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        if not _migrated:
            migrate(g.db)
            _migrated = True
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def is_admin() -> bool:
    u = A.current_user()
    return bool(u) and u["role"] == "admin"


def scope_bid():
    """Barangay this view is limited to; None means every barangay.

    Mirrors current_barangay_id() in the PHP system: a secretary or resident is
    pinned to their own barangay, an administrator sees all of them and may
    narrow the view with ?barangay_id=.
    """
    u = A.current_user()
    if not u:
        return None
    if u["role"] == "admin":
        return request.args.get("barangay_id", type=int) or None
    return u["barangay_id"]


def scoped_record(table, rid, column="barangay_id"):
    """Fetch one record, but only if it belongs to the viewer's barangay.

    The list queries are narrowed by brgy_where(); this is the same rule for a
    single record reached by its id. Without it a secretary could open, print
    or change another barangay's records just by changing the number in the
    URL. An administrator is not pinned to a barangay and sees them all.

    Mirrors the barangay check secretary/resident_accounts.php makes before it
    acts on an account, including writing the refusal to the access log.
    """
    row = db().execute("SELECT * FROM %s WHERE id = ?" % table, (rid,)).fetchone()
    if row is None:
        abort(404)
    bid = scope_bid()
    if bid and row[column] != bid:
        A.log_access(db(), "cross_barangay_denied:" + table, table, rid, "denied")
        abort(403, "That record belongs to another barangay.")
    return row


def brgy_where(alias="", column="barangay_id"):
    """Returns (sql_fragment, args) that narrows a query to the view's barangay."""
    bid = scope_bid()
    if not bid:
        return "", []
    col = f"{alias}.{column}" if alias else column
    return f" AND {col} = ?", [bid]


def logo_slug(name):
    """BARANGAY NAME -> barangay-name, the same rule as logo_slug() in
    includes/logos.php, so the seal files line up with the PHP ones."""
    return re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")


# --------------------------------------------------------- document logos
# A certificate uses four images. Each barangay may upload its own copy of
# every one; until it does, the file shipped with the system is used. Mirrors
# includes/logos.php, including the storage layout uploads/seals/b<id>-<slot>.png.
LOGO_SLOTS = {
    "seal": ("Barangay seal with ribbon",
             "Top right of every certificate.",
             "The full seal including the ribbons, on a transparent background."),
    "watermark": ("Plain round seal (watermark)",
                  "Faint watermark behind the text. Also used at the top right"
                  " when there is no ribbon seal.",
                  "Only the round seal, no ribbons, on a transparent background."),
    "municipal": ("Municipal seal",
                  "Top left of every certificate.",
                  "The official seal of the municipality."),
    "bagong": ("Bagong Pilipinas logo",
               "Top left, beside the municipal seal.",
               "The Bagong Pilipinas logo, on a transparent background."),
}
SEALS = BASE / "uploads" / "seals"
LOGO_MAX = 8 * 1024 * 1024          # 8MB, the ceiling the PHP also applies


def logo_upload_path(bid, slot):
    """Where barangay <bid>'s own upload for <slot> lives, whether or not it
    exists yet. Keyed by id, not name, so renaming a barangay never loses it."""
    return SEALS / ("b%d-%s.png" % (int(bid), slot))


def logo_builtin_rel(slug, slot):
    return {"seal": "seals/%s.png" % slug if slug else None,
            "watermark": "seals/%s-watermark.png" % slug if slug else None,
            "municipal": "logo.png",
            "bagong": "bagong_pilipinas.png"}.get(slot)


def brgy_logo(bid, slug, slot):
    """The image to use for one slot: the barangay's own upload wins, else the
    built-in file, else nothing. Returns {source, url, path} or None."""
    if slot not in LOGO_SLOTS:
        return None
    up = logo_upload_path(bid, slot)
    if bid and up.is_file():
        return {"source": "uploaded", "path": up,
                "url": url_for("seal_file", name=up.name,
                               v=int(up.stat().st_mtime))}
    rel = logo_builtin_rel(slug, slot)
    if rel:
        f = BASE / "static" / "assets" / "img" / rel
        if f.is_file():
            return {"source": "builtin", "path": f,
                    "url": url_for("static", filename="assets/img/" + rel)}
    return None


@app.route("/uploads/seals/<path:name>")
@A.require_login
def seal_file(name):
    return send_from_directory(SEALS, name)


def measure_seal(path):
    """Where the medallion sits inside a ribbon seal, as fractions of the image
    height. Ported from cert_seal_geometry() in includes/certificate.php: scan
    the centre column for the seal's green ring, top and bottom. Cached beside
    the file as <name>.json, as the PHP caches it."""
    default = {"center": 0.4045, "ring": 0.7117}       # Centro Sur's seal
    path = Path(path)
    cache = path.with_suffix(".json")
    if cache.is_file() and cache.stat().st_mtime >= path.stat().st_mtime:
        try:
            g = json.loads(cache.read_text())
            if g.get("v") == 2 and "center" in g and "ring" in g:
                return {"center": float(g["center"]), "ring": float(g["ring"])}
        except (ValueError, OSError):
            pass
    try:
        from PIL import Image
    except ImportError:
        return default
    try:
        with Image.open(path) as im:
            im = im.convert("RGBA")
            w, h = im.size
            cx = w // 2
            px = im.load()

            def green(y):
                r, g, b, a = px[cx, y]
                return a > 127 and g > 45 and g > r + 25 and g > b + 25

            def edge(rng):
                run = 0
                for y in rng:
                    run = run + 1 if green(y) else 0
                    if run >= 3:
                        return y
                return None

            top = edge(range(h))
            bottom = edge(range(h - 1, -1, -1))
    except (OSError, ValueError):
        return default
    if top is None or bottom is None or abs(bottom - top) < h * 0.3:
        return default
    top, bottom = min(top, bottom), max(top, bottom)
    g = {"v": 2, "center": round((top + bottom) / 2 / h, 4),
         "ring": round((bottom - top) / h, 4)}
    try:
        cache.write_text(json.dumps(g))
    except OSError:
        pass
    return {"center": g["center"], "ring": g["ring"]}


def save_logo_upload(file_storage, bid, slot):
    """Validate an upload and store it as barangay <bid>'s <slot>.
    Returns None on success, or a message to show the user.

    Like the PHP, the image is decoded and re-saved as PNG: that normalises the
    format and drops anything in the file that is not image data."""
    if not bid or slot not in LOGO_SLOTS:
        return "Unknown logo."
    if not file_storage or not file_storage.filename:
        return "Choose an image file first."
    file_storage.stream.seek(0, 2)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    if size > LOGO_MAX:
        return "That file is too large. The limit is 8 MB."
    try:
        from PIL import Image
    except ImportError:
        return ("This copy cannot process images yet. Install Pillow"
                " (pip install pillow) and restart, then try again.")
    try:
        im = Image.open(file_storage.stream)
        im.load()
    except Exception:
        return "That file is not a PNG, JPG, GIF or WebP image."
    if im.format not in ("PNG", "JPEG", "GIF", "WEBP"):
        return "That file is not a PNG, JPG, GIF or WebP image."
    w, h = im.size
    if w < 64 or h < 64:
        return "That image is too small. Use one at least 64 pixels wide and tall."
    if w > 8000 or h > 8000:
        return "That image is too large. Use one no bigger than 8000 pixels on a side."
    im = im.convert("RGBA")
    scale = min(1.0, 1600.0 / max(w, h))       # shrink anything over 1600px
    if scale < 1:
        im = im.resize((max(1, round(w * scale)), max(1, round(h * scale))),
                       Image.LANCZOS)
    SEALS.mkdir(parents=True, exist_ok=True)
    dest = logo_upload_path(bid, slot)
    part = dest.with_suffix(".part")
    try:
        im.save(part, "PNG", optimize=True)
        part.replace(dest)
    except OSError:
        part.unlink(missing_ok=True)
        return "The server could not save the image."
    dest.with_suffix(".json").unlink(missing_ok=True)   # re-measured on next use
    return None


def barangay_logos(brgy):
    """The four images a certificate uses, with the barangay's own uploads
    winning over the built-in files.

    `seal_style` sizes the ribbon seal by its MEDALLION rather than by the whole
    image, and nudges it so the medallion's centre lines up with the rest of the
    letterhead — the same two lines certificate.php computes:

        height     = 23mm / ring
        translateY = (0.5 - center) * height

    Without it a ribbon seal renders enormous, because the ribbons stick out
    well past the medallion, and it rides over the centre text.
    """
    bid = brgy["id"] if brgy else 0
    slug = logo_slug(brgy["name"]) if brgy else ""
    got = {k: brgy_logo(bid, slug, k) for k in LOGO_SLOTS}

    ribbon, watermark = got["seal"], got["watermark"]
    header = ribbon or watermark
    style = ""
    if ribbon:
        g = measure_seal(ribbon["path"])
        hh = 23.0 / g["ring"]
        style = "height:%.2fmm;transform:translateY(%.2fmm)" % (
            hh, (0.5 - g["center"]) * hh)

    def u(x):
        return x["url"] if x else None

    return {
        "seal": u(header),
        "seal_round": ribbon is None,
        "seal_style": style,
        # The PHP's chain: watermark, else the ribbon seal, else the municipal.
        "watermark": u(watermark or ribbon or got["municipal"]),
        "municipal": u(got["municipal"]),
        "bagong": u(got["bagong"]),
    }


def initials_of(*names):
    """Two-letter fallback shown when there is no photo, as the PHP does."""
    out = ""
    for n in names:
        for part in str(n or "").split():
            if part and part[0].isalpha():
                out += part[0].upper()
    return out[:2] or "?"


def save_photo(file_storage, old=None):
    """Store an uploaded resident photo. Returns (path_or_old, error_or_None).

    Mirrors the upload block in pages/resident_add.php: JPG/JPEG/PNG/GIF only,
    at most 10MB, saved under uploads/residents with a generated name.
    """
    if not file_storage or not file_storage.filename:
        return old, None
    ext = file_storage.filename.rsplit(".", 1)[-1].lower() if "." in file_storage.filename else ""
    if ext not in PHOTO_TYPES:
        return old, "Invalid photo type. Allowed formats: JPG, JPEG, PNG, GIF."
    file_storage.stream.seek(0, 2)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    if size > MAX_PHOTO:
        return old, "Photo is too large. Maximum size is 10MB."
    UPLOADS.mkdir(parents=True, exist_ok=True)
    name = "resident_%s.%s" % (secrets.token_hex(8), ext)
    file_storage.save(UPLOADS / name)
    return "uploads/residents/" + name, None


@app.route("/uploads/residents/<path:name>")
@A.require_login
def resident_photo(name):
    """Uploaded photos are personal data, so they are never served straight off
    the filesystem like a static file: staff may fetch the photos of their own
    barangay, and a resident only their own."""
    u = A.current_user()
    rel = "uploads/residents/" + name
    if u["role"] == "resident":
        own = db().execute("SELECT photo FROM resident WHERE id = ?",
                           (u["resident_id"],)).fetchone()
        if not own or own["photo"] != rel:
            abort(403)
    else:
        owner = db().execute("SELECT barangay_id FROM resident WHERE photo = ?",
                             (rel,)).fetchone()
        bid = scope_bid()
        if owner is None or (bid and owner["barangay_id"] != bid):
            abort(403)
    return send_from_directory(UPLOADS, name)


def age_of(birthdate: str) -> int:
    b = datetime.strptime(birthdate, "%Y-%m-%d").date()
    t = date.today()
    return t.year - b.year - ((t.month, t.day) < (b.month, b.day))


@app.context_processor
def inject_barangay():
    c = db()
    bid = scope_bid()
    if bid:
        row = c.execute("SELECT * FROM barangay WHERE id = ?", (bid,)).fetchone()
    else:
        row = c.execute("SELECT * FROM barangay ORDER BY id LIMIT 1").fetchone()
    return {"brgy": row, "today": date.today().isoformat(),
            "user": A.current_user(), "role_label": A.role_label,
            "viewing_all": bid is None and is_admin(),
            "is_admin": is_admin()}


app.jinja_env.filters["age"] = age_of


# ---------------------------------------------------------------- dashboard
GLANCE = [
    # label, full name, spark key, icon, tone, link endpoint
    ("Residents",  "Residents registered",     "residents", "users",           "navy",   "residents"),
    ("Households", "Households",               "house",     "house",           "teal",   "households"),
    ("Documents",  "Document requests",        "docs",      "file-text",       "amber",  "documents"),
    ("Blotters",   "Blotter records",          "blotters",  "clipboard",       "coral",  "blotters"),
    ("PWDs",       "Persons with disability",  "pwd",       "accessibility",   "green",  "residents"),
    ("Students",   "Students",                 "students",  "graduation-cap",  "violet", "residents"),
    ("Seniors",    "Seniors (60+)",            "seniors",   "user",            "amber",  "residents"),
    ("IP",         "Indigenous People (IP)",   "ip",        "leaf",            "teal",   "residents"),
    ("4Ps",        "4Ps beneficiaries",        "fourps",    "wallet",          "coral",  "residents"),
]
MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
SENIOR_SQL = ("CAST(strftime('%Y','now') AS INTEGER)"
              " - CAST(strftime('%Y', birthdate) AS INTEGER) >= 60")


def time_ago(ts):
    """Same wording as time_ago() in pages/dashboard.php."""
    if not ts:
        return ""
    try:
        then = datetime.fromisoformat(ts) if "T" in ts or " " in ts else \
            datetime.combine(date.fromisoformat(ts[:10]), datetime.min.time())
    except ValueError:
        return ts
    diff = (datetime.now() - then).total_seconds()
    if diff < 60:
        return "just now"
    if diff < 3600:
        return "%d min ago" % (diff // 60)
    if diff < 86400:
        return "%d hr ago" % (diff // 3600)
    if diff < 604800:
        d = int(diff // 86400)
        return "%d day%s ago" % (d, "" if d == 1 else "s")
    return then.strftime("%b %-d, %Y")


def spark_build(monthly, months, current_total, prev_total):
    """Mirrors spark_build(): the series, the change against the first half,
    and whether that change is meaningful (there was a period to compare to)."""
    data = [int(monthly.get(m, 0)) for m in months]
    cur = sum(data) or current_total
    if prev_total > 0:
        pct = ((cur - prev_total) / prev_total) * 100
    else:
        pct = 100.0 if cur > 0 else 0.0
    return {"data": data, "pct": pct, "up": (cur - prev_total) >= 0,
            "prev": prev_total, "meaningful": prev_total > 0}


@app.route("/")
@A.require_staff
def dashboard():
    c = db()
    me = A.current_user()
    this_year = date.today().year

    # ---- filters: year, and barangay for an administrator ----------------
    years = {this_year}
    for q, col in (("SELECT MIN(substr(created_at,1,4)) FROM resident", None),
                   ("SELECT MIN(substr(requested_on,1,4)) FROM document_request", None),
                   ("SELECT MIN(substr(filed_on,1,4)) FROM blotter", None)):
        v = c.execute(q).fetchone()[0]
        if v:
            years.add(int(v))
    captured = {r[0] for r in c.execute(
        "SELECT DISTINCT stat_year FROM barangay_yearly_stats")}
    years |= captured
    year_options = sorted(range(min(years), this_year + 1) , reverse=True)
    year_options = sorted(set(year_options) | captured, reverse=True)
    sel_year = request.args.get("year", type=int) or this_year
    if sel_year not in year_options:
        sel_year = this_year

    sel_brgy = (request.args.get("barangay", type=int) or 0) if is_admin() \
        else (me["barangay_id"] or 0)
    scoped = (not is_admin()) or sel_brgy > 0
    scope_sql = " AND barangay_id = ?" if scoped else ""
    scope_args = [sel_brgy] if scoped else []

    brgy_name = "All Barangays"
    if scoped and sel_brgy:
        row = c.execute("SELECT name FROM barangay WHERE id = ?", (sel_brgy,)).fetchone()
        brgy_name = row["name"] if row else "Selected barangay"

    y = str(sel_year)
    one = lambda sql, *a: c.execute(sql, a).fetchone()[0]

    def count(table, extra="", date_col="created_at"):
        return one("SELECT COUNT(*) FROM %s WHERE substr(%s,1,4) = ?%s%s"
                   % (table, date_col, extra, scope_sql), y, *scope_args)

    # ---- a past year prefers its frozen snapshot, as the PHP does ---------
    snap = None
    if sel_year < this_year:
        snap = c.execute(
            "SELECT * FROM barangay_yearly_stats WHERE stat_year = ? AND barangay_id = ?",
            (sel_year, sel_brgy if scoped else 0)).fetchone()
    using_snapshot = snap is not None

    residents = count("resident", " AND archived = 0")
    households = count("household", " AND deleted_at IS NULL")
    docs = count("document_request", date_col="requested_on")
    blotters = count("blotter", date_col="filed_on")
    pwd = count("resident", " AND archived = 0 AND is_pwd = 1")
    students = count("resident", " AND archived = 0 AND is_student = 1")
    seniors = count("resident", " AND archived = 0 AND " + SENIOR_SQL)
    ip = count("resident", " AND archived = 0 AND is_ip = 1")
    fourps = count("resident", " AND archived = 0 AND is_4ps = 1")
    male = count("resident", " AND archived = 0 AND sex = 'M'")
    female = count("resident", " AND archived = 0 AND sex = 'F'")

    if using_snapshot:
        residents, households = snap["residents"], snap["households"]
        students, pwd, seniors = snap["students"], snap["pwd"], snap["seniors"]
        docs, blotters = snap["documents"], snap["blotters"]
        male, female = snap["male"], snap["female"]

    # ---- growth chart: the 12 months of the selected year -----------------
    months = ["%04d-%02d" % (sel_year, m) for m in range(1, 13)]
    growth = [0] * 12
    for r in c.execute(
            "SELECT substr(created_at,1,7) ym, COUNT(*) n FROM resident"
            " WHERE archived = 0 AND substr(created_at,1,4) = ?" + scope_sql +
            " GROUP BY ym", [y] + scope_args):
        if r["ym"] in months:
            growth[months.index(r["ym"])] = r["n"]

    # ---- sparklines: Jul-Dec against Jan-Jun of the same year -------------
    spark_months = months[6:]
    half = "%04d-07" % sel_year
    jan = "%04d-01" % sel_year

    def monthly(table, date_col, extra=""):
        return {r["ym"]: r["n"] for r in c.execute(
            "SELECT substr(%s,1,7) ym, COUNT(*) n FROM %s WHERE substr(%s,1,7) >= ?%s%s"
            " GROUP BY ym" % (date_col, table, date_col, extra, scope_sql),
            [half] + scope_args)}

    def prev_total(table, date_col, extra=""):
        return one("SELECT COUNT(*) FROM %s WHERE substr(%s,1,7) >= ?"
                   " AND substr(%s,1,7) < ?%s%s"
                   % (table, date_col, date_col, extra, scope_sql),
                   jan, half, *scope_args)

    defs = {
        "residents": ("resident", "created_at", " AND archived = 0", residents),
        "house": ("household", "created_at", " AND deleted_at IS NULL", households),
        "docs": ("document_request", "requested_on", "", docs),
        "blotters": ("blotter", "filed_on", "", blotters),
        "pwd": ("resident", "created_at", " AND archived = 0 AND is_pwd = 1", pwd),
        "students": ("resident", "created_at", " AND archived = 0 AND is_student = 1", students),
        "seniors": ("resident", "created_at", " AND archived = 0 AND " + SENIOR_SQL, seniors),
        "ip": ("resident", "created_at", " AND archived = 0 AND is_ip = 1", ip),
        "fourps": ("resident", "created_at", " AND archived = 0 AND is_4ps = 1", fourps),
    }
    sparks = {k: spark_build(monthly(t, d, e), spark_months, total, prev_total(t, d, e))
              for k, (t, d, e, total) in defs.items()}

    totals = {"residents": residents, "house": households, "docs": docs,
              "blotters": blotters, "pwd": pwd, "students": students,
              "seniors": seniors, "ip": ip, "fourps": fourps}

    # ---- male/female split inside each classification ---------------------
    # The donut's slices overlap (one person is both Male and a Student), so
    # the ring alone cannot say how many of the students are women. This reads
    # each classification and splits it by sex.
    #
    # Always computed live, even for a snapshot year: barangay_yearly_stats
    # stores male and female as whole-population totals, with no per-
    # classification columns, so there is nothing frozen to read. The PHP does
    # the same for its IP and 4Ps figures.
    # Keyed by the donut's own slice labels, so the tooltip can look a slice up
    # by name when it is hovered or tapped.
    sex_split = {}
    for label, cond in (("Senior Citizens", SENIOR_SQL),
                        ("PWD", "is_pwd = 1"),
                        ("Students", "is_student = 1"),
                        ("IP", "is_ip = 1"),
                        ("4Ps", "is_4ps = 1")):
        m = count("resident", " AND archived = 0 AND sex = 'M' AND " + cond)
        f = count("resident", " AND archived = 0 AND sex = 'F' AND " + cond)
        sex_split[label] = {"male": m, "female": f}

    # ---- population donut -------------------------------------------------
    pop = [("Male", male, "#0E7490"), ("Female", female, "#E58B82"),
           ("Senior Citizens", seniors, "#F59E0B"), ("PWD", pwd, "#16A34A"),
           ("Students", students, "#075B6B"), ("IP", ip, "#1D4ED8"),
           ("4Ps", fourps, "#EA580C")]
    pop = [p for p in pop if p[1] > 0]

    # ---- document statuses -------------------------------------------------
    doc_status = {"Pending": 0, "Processing": 0, "Released": 0}
    for r in c.execute(
            "SELECT status, COUNT(*) n FROM document_request"
            " WHERE substr(requested_on,1,4) = ?" + scope_sql + " GROUP BY status",
            [y] + scope_args):
        if r["status"] in doc_status:
            doc_status[r["status"]] = r["n"]

    recent_blotters = c.execute(
        "SELECT * FROM blotter WHERE substr(filed_on,1,4) = ?" + scope_sql +
        " ORDER BY filed_on DESC, id DESC LIMIT 4", [y] + scope_args).fetchall()

    blot_month = count("blotter", date_col="filed_on") if sel_year != this_year else one(
        "SELECT COUNT(*) FROM blotter WHERE filed_on >= ?" + scope_sql,
        date.today().replace(day=1).isoformat(), *scope_args)

    # ---- recent activity ---------------------------------------------------
    activity = []
    for r in c.execute(
            "SELECT first_name, last_name, suffix, created_at ts FROM resident"
            " WHERE archived = 0 AND substr(created_at,1,4) = ?" + scope_sql +
            " ORDER BY created_at DESC, id DESC LIMIT 5", [y] + scope_args):
        activity.append({
            "ts": r["ts"], "tone": "", "icon": "user-plus",
            "title": "New resident registered",
            "desc": " ".join(x for x in (r["first_name"], r["last_name"], r["suffix"]) if x)
                    + " was added to the resident database",
            "href": url_for("residents")})
    for r in c.execute(
            "SELECT d.doc_type, d.status, d.requested_on ts, r.first_name, r.last_name"
            " FROM document_request d JOIN resident r ON r.id = d.resident_id"
            " WHERE substr(d.requested_on,1,4) = ?" +
            (" AND d.barangay_id = ?" if scoped else "") +
            " ORDER BY d.requested_on DESC, d.id DESC LIMIT 5", [y] + scope_args):
        released = r["status"] == "Released"
        activity.append({
            "ts": r["ts"], "tone": "green" if released else "amber",
            "icon": "check-circle" if released else "file-text",
            "title": "Document released" if released else "Document request submitted",
            "desc": "%s — %s %s" % (r["doc_type"], r["first_name"], r["last_name"]),
            "href": url_for("documents")})
    for r in c.execute(
            "SELECT case_no, narration, filed_on ts FROM blotter"
            " WHERE substr(filed_on,1,4) = ?" + scope_sql +
            " ORDER BY filed_on DESC, id DESC LIMIT 5", [y] + scope_args):
        activity.append({
            "ts": r["ts"], "tone": "coral", "icon": "alert-triangle",
            "title": "Blotter record created",
            "desc": "Incident: %s (Entry #%s)" % (r["narration"], r["case_no"]),
            "href": url_for("blotters")})
    activity.sort(key=lambda a: a["ts"], reverse=True)
    activity = activity[:6]

    # ---- per-barangay breakdown (admin, all barangays) ---------------------
    show_breakdown = is_admin() and not scoped
    breakdown, bd_totals = [], dict.fromkeys(
        ("residents", "households", "students", "pwd", "seniors", "ip",
         "fourps", "documents", "blotters"), 0)
    if show_breakdown:
        rows = {r["id"]: {"name": r["name"], **dict.fromkeys(bd_totals, 0)}
                for r in c.execute("SELECT id, name FROM barangay ORDER BY name")}
        for r in c.execute(
                "SELECT barangay_id b, COUNT(*) residents,"
                " SUM(is_student) students, SUM(is_pwd) pwd,"
                " SUM(CASE WHEN " + SENIOR_SQL + " THEN 1 ELSE 0 END) seniors,"
                " SUM(is_ip) ip, SUM(is_4ps) fourps"
                " FROM resident WHERE archived = 0 AND substr(created_at,1,4) = ?"
                " GROUP BY b", (y,)):
            if r["b"] in rows:
                for k in ("residents", "students", "pwd", "seniors", "ip", "fourps"):
                    rows[r["b"]][k] = int(r[k] or 0)
        for table, col, key in (("household", "created_at", "households"),
                                ("document_request", "requested_on", "documents"),
                                ("blotter", "filed_on", "blotters")):
            for r in c.execute(
                    "SELECT barangay_id b, COUNT(*) n FROM %s"
                    " WHERE substr(%s,1,4) = ? GROUP BY b" % (table, col), (y,)):
                if r["b"] in rows:
                    rows[r["b"]][key] = r["n"]
        breakdown = list(rows.values())
        for v in breakdown:
            for k in bd_totals:
                bd_totals[k] += v[k]

    payload = {
        "growth": {"labels": MONTH_NAMES, "data": growth, "color": "#0E7490"},
        "population": {"labels": [p[0] for p in pop], "data": [p[1] for p in pop],
                       "colors": [p[2] for p in pop]},
        "sexsplit": sex_split,
        "sparks": dict({"labels": MONTH_NAMES[6:]},
                       **{k: v["data"] for k, v in sparks.items()}),
    }

    return render_template(
        "dashboard.html", payload=payload, glance=GLANCE, sparks=sparks,
        totals=totals, doc_status=doc_status, doc_total=sum(doc_status.values()),
        docs=docs, blotters=blotters, blot_month=blot_month,
        recent_blotters=recent_blotters, activity=activity, time_ago=time_ago,
        sel_year=sel_year, sel_brgy=sel_brgy, year_options=year_options,
        captured=captured, brgy_name=brgy_name, this_year=this_year,
        using_snapshot=using_snapshot, show_breakdown=show_breakdown,
        breakdown=breakdown, bd_totals=bd_totals,
        all_barangays=c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall()
        if is_admin() else None)


# ---------------------------------------------------------------- residents
@app.route("/residents")
@A.require_staff
def residents():
    q = request.args.get("q", "").strip()
    sql = """SELECT r.*, h.number AS hh_number, h.purok FROM resident r
             LEFT JOIN household h ON h.id = r.household_id
             WHERE r.archived = 0"""
    w, args = brgy_where("r")
    sql += w
    if q:
        sql += " AND (r.first_name LIKE ? OR r.last_name LIKE ? OR h.number LIKE ? OR h.purok LIKE ?)"
        args += [f"%{q}%"] * 4
    sql += " ORDER BY r.last_name, r.first_name"
    return render_template("residents.html", rows=db().execute(sql, args).fetchall(), q=q)


@app.route("/residents/new", methods=["GET", "POST"])
@app.route("/residents/<int:rid>/edit", methods=["GET", "POST"])
@A.require_staff
def resident_form(rid=None):
    c = db()
    row = scoped_record("resident", rid) if rid else None
    photo_error = None
    if request.method == "POST":
        f = request.form
        photo, photo_error = save_photo(request.files.get("photo"),
                                        row["photo"] if row else None)
        vals = (
            f["first_name"].strip(), f.get("middle_name", "").strip(),
            f["last_name"].strip(), f.get("suffix", "").strip(),
            f["birthdate"], f["sex"], f["civil_status"],
            f.get("occupation", "").strip(), f.get("contact", "").strip(),
            photo,
            f.get("household_id") or None,
            scope_bid() or A.current_user()["barangay_id"]
            or c.execute("SELECT id FROM barangay ORDER BY id LIMIT 1").fetchone()[0],
            1 if f.get("is_head") else 0,
            1 if f.get("is_indigent") else 0,
            1 if f.get("is_student") else 0,
            1 if f.get("is_pwd") else 0,
            1 if f.get("is_4ps") else 0,
            1 if f.get("is_ip") else 0,
        )
        if rid:
            c.execute(
                """UPDATE resident SET first_name=?, middle_name=?, last_name=?, suffix=?,
                   birthdate=?, sex=?, civil_status=?, occupation=?, contact=?,
                   photo=?, household_id=?, barangay_id=?, is_head=?, is_indigent=?,
                   is_student=?, is_pwd=?, is_4ps=?, is_ip=? WHERE id=?""", vals + (rid,))
        else:
            c.execute(
                """INSERT INTO resident (first_name, middle_name, last_name, suffix,
                   birthdate, sex, civil_status, occupation, contact, photo,
                   household_id, barangay_id, is_head, is_indigent, is_student,
                   is_pwd, is_4ps, is_ip, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                vals + (date.today().isoformat(),))
        if photo_error:
            return render_template(
                "resident_form.html", r=row, photo_error=photo_error,
                households=c.execute("SELECT * FROM household ORDER BY number").fetchall(),
                civil_statuses=CIVIL_STATUSES)
        c.commit()
        return redirect(url_for("residents"))

    hw, hwa = brgy_where()
    households = c.execute(
        "SELECT * FROM household WHERE 1=1" + hw + " ORDER BY number", hwa).fetchall()
    return render_template("resident_form.html", r=row, households=households,
                           civil_statuses=CIVIL_STATUSES)


@app.route("/residents/<int:rid>/archive", methods=["POST"])
@A.require_staff
def archive_resident(rid):
    c = db()
    scoped_record("resident", rid)
    c.execute("UPDATE resident SET archived = 1 WHERE id = ?", (rid,))
    c.commit()
    return redirect(url_for("residents"))


# --------------------------------------------------------------- households
@app.route("/households")
@A.require_staff
def households():
    rows = db().execute(
        """SELECT h.*, COUNT(r.id) AS members,
                  (SELECT r2.first_name || ' ' || r2.last_name FROM resident r2
                   WHERE r2.household_id = h.id AND r2.is_head = 1 LIMIT 1) AS head
           FROM household h
           LEFT JOIN resident r ON r.household_id = h.id AND r.archived = 0
           WHERE 1=1""" + brgy_where("h")[0] +
        " GROUP BY h.id ORDER BY h.purok, h.number", brgy_where("h")[1]
    ).fetchall()
    return render_template("households.html", rows=rows)


# ----------------------------------------------------------------- blotters
@app.route("/blotters")
@A.require_staff
def blotters():
    w, wa = brgy_where()
    rows = db().execute(
        "SELECT * FROM blotter WHERE 1=1" + w + " ORDER BY filed_on DESC, id DESC", wa
    ).fetchall()
    return render_template("blotters.html", rows=rows)


@app.route("/blotters/new", methods=["GET", "POST"])
@A.require_staff
def blotter_new():
    c = db()
    if request.method == "POST":
        f = request.form
        n = c.execute("SELECT COUNT(*) FROM blotter").fetchone()[0] + 1
        c.execute(
            """INSERT INTO blotter (case_no, filed_on, complainant, respondent,
               narration, relief_sought, barangay_id) VALUES (?,?,?,?,?,?,?)""",
            (f"BLT-{date.today().year}-{n:03d}", f["filed_on"], f["complainant"].strip(),
             f["respondent"].strip(), f["narration"].strip(), f["relief_sought"].strip(),
             A.current_user()["barangay_id"] or scope_bid()))
        c.commit()
        return redirect(url_for("blotters"))
    return render_template("blotter_form.html")


@app.route("/blotters/<int:bid>/resolve", methods=["POST"])
@A.require_staff
def blotter_resolve(bid):
    c = db()
    scoped_record("blotter", bid)
    c.execute("UPDATE blotter SET status = 'Resolved' WHERE id = ?", (bid,))
    c.commit()
    return redirect(url_for("blotters"))


# -------------------------------------------------------------- certificates
# Which certificate each document type prints as, and the control-number code
# the PHP uses for it. The 'plain' flag picks the simpler letterhead that
# documents/certification.php uses (no band, no watermark).
CERT_TYPES = {
    "Barangay Clearance":        ("clearance",  "CLR"),
    "Business Clearance":        ("clearance",  "BCL"),
    "Barangay Permit":           ("permit",     "PMT"),
    "Certificate of Residency":  ("residency",  "RES"),
    "Certificate of Indigency":  ("indigency",  "IND"),
    "Certification of Good Moral": ("good_moral", "COGN"),
    "Affidavit of Solo Parent":  ("solo_parent", "SOLO"),
    "Animal Travel Pass":        ("animal",     "ATP"),
}


def cert_ordinal(n):
    """1 -> 1st, 22 -> 22nd, 11 -> 11th. Same as cert_ordinal() in the PHP."""
    n = int(n)
    if n % 100 in (11, 12, 13):
        return "%dth" % n
    return "%d%s" % (n, {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th"))


def cert_control_no(c, did, code, year):
    """Assign <CODE>-YYYY-NNN to a request once, then keep it. The PHP takes a
    database lock to serialise this; SQLite serialises writes already."""
    row = c.execute("SELECT control_no FROM document_request WHERE id = ?",
                    (did,)).fetchone()
    if row and row["control_no"]:
        return row["control_no"]
    prefix = "%s-%d-" % (code, year)
    used = c.execute(
        "SELECT control_no FROM document_request WHERE control_no LIKE ?",
        (prefix + "%",)).fetchall()
    nums = [int(r["control_no"].rsplit("-", 1)[-1]) for r in used
            if r["control_no"].rsplit("-", 1)[-1].isdigit()]
    no = "%s%03d" % (prefix, (max(nums) + 1) if nums else 1)
    c.execute("UPDATE document_request SET control_no = ? WHERE id = ?", (no, did))
    c.commit()
    return no


# ---------------------------------------------------------------- documents
@app.route("/documents")
@A.require_staff
def documents():
    status = request.args.get("status", "")
    sql = """SELECT d.*, r.first_name, r.last_name FROM document_request d
             JOIN resident r ON r.id = d.resident_id WHERE 1=1"""
    w, args = brgy_where("d")
    sql += w
    if status:
        sql += " AND d.status = ?"
        args = args + [status]
    sql += " ORDER BY CASE d.status WHEN 'Pending' THEN 0 WHEN 'Processing' THEN 1 ELSE 2 END, d.id DESC"
    return render_template("documents.html", rows=db().execute(sql, args).fetchall(),
                           status=status)


@app.route("/documents/new", methods=["GET", "POST"])
@A.require_staff
def document_new():
    c = db()
    if request.method == "POST":
        f = request.form
        c.execute(
            """INSERT INTO document_request (resident_id, barangay_id, doc_type, purpose,
               requested_on) VALUES (?,?,?,?,?)""",
            (f["resident_id"],
             c.execute("SELECT barangay_id FROM resident WHERE id = ?",
                       (f["resident_id"],)).fetchone()[0],
             f["doc_type"], f["purpose"].strip(), date.today().isoformat()))
        c.commit()
        return redirect(url_for("documents"))
    pw, pwa = brgy_where()
    people = c.execute(
        "SELECT id, first_name, last_name FROM resident WHERE archived = 0" + pw +
        " ORDER BY last_name", pwa).fetchall()
    return render_template("document_form.html", people=people, doc_types=DOC_TYPES)


@app.route("/documents/<int:did>/advance", methods=["POST"])
@A.require_staff
def document_advance(did):
    c = db()
    row = scoped_record("document_request", did)
    nxt = STATUS_FLOW.get(row["status"])
    if nxt:
        released = date.today().isoformat() if nxt == "Released" else None
        c.execute("UPDATE document_request SET status = ?, released_on = ? WHERE id = ?",
                  (nxt, released, did))
        c.commit()
    return redirect(url_for("documents"))


@app.route("/documents/<int:did>/print")
@A.require_staff
def document_print(did):
    """The A4 certificate, following includes/certificate.php and the per-type
    files under documents/. The wording of each type is reproduced from those
    files; the layout comes from certificate.css, lifted from the same source."""
    scoped_record("document_request", did)
    c = db()
    d = c.execute(
        """SELECT d.*, r.first_name, r.middle_name, r.last_name, r.suffix, r.birthdate,
                  r.civil_status, r.sex, r.photo, h.purok, h.address
           FROM document_request d JOIN resident r ON r.id = d.resident_id
           LEFT JOIN household h ON h.id = r.household_id WHERE d.id = ?""", (did,)).fetchone()
    if d is None:
        abort(404)
    b = c.execute("SELECT * FROM barangay WHERE id = ?", (d["barangay_id"],)).fetchone()

    kind, code = CERT_TYPES.get(d["doc_type"], ("clearance", "CLR"))
    # The date of issuance is the release date, fixed once — never today's date
    # for an already-released document, exactly as the PHP pins it.
    issued = date.fromisoformat(d["released_on"] or d["requested_on"])
    control_no = cert_control_no(c, did, code, issued.year)

    name = " ".join(x for x in (d["first_name"], d["middle_name"], d["last_name"],
                                d["suffix"]) if x)
    sex = (d["sex"] or "").upper()
    brgy_title = b["name"].title().replace("Sto.", "Sto.")
    place_line = "Barangay %s, %s %s" % (brgy_title, b["municipality"], b["province"])
    captain = (b["captain"] or "").strip()
    if captain.lower().startswith("hon."):
        captain = captain[4:].strip()

    ctx = {
        "kind": kind,
        "full_name": name,
        "name_upper": name.upper(),
        "age": age_of(d["birthdate"]),
        "civil_status": (d["civil_status"] or "").lower(),
        "he_she": "he" if sex == "M" else ("she" if sex == "F" else "he/she"),
        "him_her": "him" if sex == "M" else ("her" if sex == "F" else "him/her"),
        "his_her": "his" if sex == "M" else ("her" if sex == "F" else "his/her"),
        "purpose": (d["purpose"] or "").strip(),
        "day": cert_ordinal(issued.day),
        "month": issued.strftime("%B"),
        "year": issued.year,
        "issued_long": issued.strftime("%B %-d, %Y"),
        "control_no": control_no,
        "barangay": brgy_title,
        "barangay_raw": b["name"],
        "place_line": place_line,
        "issued_at": "%s, %s %s" % (brgy_title, b["municipality"], b["province"]),
        "captain_line": ("HON. " + captain.upper()) if captain else "",
        "address": ", ".join(x for x in (d["address"], d["purok"]) if x),
    }
    return render_template("certificate.html", d=d, brgy=b, c=ctx,
                           logos=barangay_logos(b))


# ----------------------------------------------------------- resident portal
@app.route("/my")
@A.require_role("resident")
def my_dashboard():
    c = db()
    rid = A.current_user()["resident_id"]
    me = c.execute(
        """SELECT r.*, h.number AS hh_number, h.purok, h.address FROM resident r
           LEFT JOIN household h ON h.id = r.household_id WHERE r.id = ?""", (rid,)).fetchone()
    docs = c.execute(
        "SELECT * FROM document_request WHERE resident_id = ? ORDER BY id DESC LIMIT 6",
        (rid,)).fetchall()
    name = f"{me['first_name']} {me['last_name']}"
    blotters = c.execute(
        "SELECT * FROM blotter WHERE complainant = ? OR respondent = ? ORDER BY id DESC",
        (name, name)).fetchall()
    return render_template("my_dashboard.html", me=me, docs=docs, blotters=blotters)


@app.route("/my/profile")
@A.require_role("resident")
def my_profile():
    me = db().execute(
        """SELECT r.*, h.number AS hh_number, h.purok, h.address FROM resident r
           LEFT JOIN household h ON h.id = r.household_id WHERE r.id = ?""",
        (A.current_user()["resident_id"],)).fetchone()
    household = db().execute(
        """SELECT * FROM resident WHERE household_id = ? AND archived = 0
           ORDER BY is_head DESC, birthdate""", (me["household_id"],)).fetchall()
    return render_template("my_profile.html", me=me, household=household)


@app.route("/my/documents/request", methods=["GET", "POST"])
@A.require_role("resident")
def my_document_request():
    c = db()
    if request.method == "POST":
        c.execute(
            """INSERT INTO document_request (resident_id, barangay_id, doc_type, purpose,
               requested_on) VALUES (?,?,?,?,?)""",
            (A.current_user()["resident_id"], A.current_user()["barangay_id"],
             request.form["doc_type"], request.form["purpose"].strip(),
             date.today().isoformat()))
        c.commit()
        A.log_access(c, "document_request", "document_request")
        return redirect(url_for("my_dashboard"))
    return render_template("my_document_request.html", doc_types=DOC_TYPES)


@app.route("/my/blotter/request", methods=["GET", "POST"])
@A.require_role("resident")
def my_blotter_request():
    c = db()
    if request.method == "POST":
        f = request.form
        me = c.execute("SELECT first_name, last_name FROM resident WHERE id = ?",
                       (A.current_user()["resident_id"],)).fetchone()
        n = c.execute("SELECT COUNT(*) FROM blotter").fetchone()[0] + 1
        c.execute(
            """INSERT INTO blotter (case_no, filed_on, complainant, respondent,
               narration, relief_sought, barangay_id) VALUES (?,?,?,?,?,?,?)""",
            (f"BLT-{date.today().year}-{n:03d}", date.today().isoformat(),
             f"{me['first_name']} {me['last_name']}", f["respondent"].strip(),
             f["narration"].strip(), f["relief_sought"].strip(),
             A.current_user()["barangay_id"]))
        c.commit()
        A.log_access(c, "blotter_request", "blotter")
        return redirect(url_for("my_dashboard"))
    return render_template("my_blotter_request.html")


@app.route("/blotters/<int:bid>/kp7")
@A.require_staff
def blotter_kp7(bid):
    row = scoped_record("blotter", bid)
    bg = db().execute("SELECT * FROM barangay WHERE id = ?",
                      (row["barangay_id"],)).fetchone()
    return render_template("kp_form_7.html", b=row, brgy=bg,
                           logos=barangay_logos(bg))


# ------------------------------------------------------------- barangays
@app.route("/barangays", methods=["GET", "POST"])
@A.require_role("admin")
def barangays():
    """Per-barangay totals, and the Punong Barangay who signs certificates.

    Mirrors admin/barangays.php. Soft-deleted/archived residents are excluded
    from every total so the numbers match the Residents page, and seniors are
    counted as age 60+, the same rule the dashboard uses.
    """
    c = db()
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "set_captain":
            bid = request.form.get("barangay_id", type=int)
            name = " ".join(request.form.get("punong_barangay", "").split())
            if name.lower().startswith("hon."):
                name = name[4:].strip()
            if bid and len(name) <= 150:
                c.execute("UPDATE barangay SET captain = ? WHERE id = ?",
                          (name or None, bid))
                c.commit()
                A.log_access(c, "barangay_captain_set", "barangay", bid)
                flash("Punong Barangay saved." if name else "Punong Barangay cleared.")
        elif action == "add":
            name = request.form.get("barangay_name", "").strip()
            if name:
                c.execute(
                    "INSERT INTO barangay (name, municipality, province) VALUES (?,?,?)",
                    (name, request.form.get("municipality", "Sto. Nino").strip(),
                     request.form.get("province", "Cagayan").strip()))
                c.commit()
                A.log_access(c, "barangay_added", "barangay")
                flash(f"{name} added.")
        return redirect(url_for("barangays", q=request.args.get("q", "") or None))

    q = request.args.get("q", "").strip()
    sql = """
        SELECT b.*,
               COUNT(CASE WHEN r.archived = 0 THEN r.id END) residents,
               COUNT(CASE WHEN r.archived = 0 AND r.is_student = 1 THEN r.id END) students,
               COUNT(CASE WHEN r.archived = 0 AND r.is_pwd = 1 THEN r.id END) pwd,
               COUNT(CASE WHEN r.archived = 0
                     AND CAST(strftime('%Y','now') AS INTEGER)
                       - CAST(strftime('%Y', r.birthdate) AS INTEGER) >= 60
                     THEN r.id END) seniors,
               COUNT(CASE WHEN r.archived = 0 AND r.is_4ps = 1 THEN r.id END) fourps,
               COUNT(CASE WHEN r.archived = 0 AND r.is_ip = 1 THEN r.id END) ip,
               COALESCE(hh.households, 0) households
          FROM barangay b
          LEFT JOIN resident r ON r.barangay_id = b.id
          LEFT JOIN (SELECT barangay_id, COUNT(*) households FROM household
                      WHERE deleted_at IS NULL GROUP BY barangay_id) hh
                 ON hh.barangay_id = b.id"""
    args = []
    if q:
        sql += " WHERE b.name LIKE ?"
        args = [f"%{q}%"]
    sql += " GROUP BY b.id ORDER BY b.name"
    rows = c.execute(sql, args).fetchall()
    keys = ("residents", "households", "students", "pwd", "seniors", "fourps", "ip")
    total = {k: sum(r[k] for r in rows) for k in keys}
    return render_template("barangays.html", rows=rows, total=total, q=q)


# ----------------------------------------------------------------- users
USER_TABS = {
    "approved":  ("All Approved",     None,        ["active"],                 False),
    "admin":     ("Administrators",   "admin",     ["active"],                 False),
    "secretary": ("Secretaries",      "secretary", ["active"],                 False),
    "resident":  ("Residents",        "resident",  ["active"],                 False),
    "pending":   ("Pending Approval", None,        ["pending"],                False),
    "blocked":   ("Not Approved",     None,        ["rejected", "suspended"],  False),
    "deleted":   ("Deleted",          None,        [],                         True),
}
STATUS_FOR = {"approve": "active", "activate": "active",
              "reject": "rejected", "suspend": "suspended"}
USER_NOTICES = {
    "approve":  "Account approved - the user can now sign in.",
    "activate": "Account reactivated - the user can sign in again.",
    "reject":   "Registration rejected - the account cannot sign in.",
    "suspend":  "Account suspended - the user has been signed out.",
    "created":  "Account created - the user can sign in right away.",
    "restored": "Account restored - the user is back in its category.",
    "deleted":  "Account deleted - it is in the Deleted tab and can be restored.",
}


def flash(msg):
    session.setdefault("flash", []).append(msg)
    session.modified = True


def take_flash():
    return session.pop("flash", [])


@app.context_processor
def inject_flash():
    return {"flashes": take_flash()}


def issue_reset_token(c, user_id, by_id):
    """One single-use token per user: issuing a new one voids the old."""
    plain = secrets.token_urlsafe(24)
    now = datetime.now()
    c.execute("DELETE FROM password_reset WHERE user_id = ? AND used_at IS NULL",
              (user_id,))
    c.execute(
        """INSERT INTO password_reset (user_id, token, issued_by, issued_at, expires_at)
           VALUES (?,?,?,?,?)""",
        (user_id, hashlib.sha256(plain.encode()).hexdigest(), by_id,
         now.isoformat(timespec="seconds"),
         (now + timedelta(hours=1)).isoformat(timespec="seconds")))
    c.commit()
    return plain


@app.route("/users", methods=["GET", "POST"])
@A.require_role("admin")
def users():
    """Account management by category. Mirrors admin/users.php.

    The PHP version emails an approval notice and the reset link; there is no
    mail server in this local copy, so the one-time link is shown on the page -
    the same fallback the PHP page uses when mail is not configured.
    """
    c = db()
    me = A.current_user()
    tab = request.args.get("tab", "approved")
    if tab not in USER_TABS:
        tab = "approved"

    if request.method == "POST":
        action = request.form.get("action", "")
        uid = request.form.get("id", type=int)

        if action == "create":
            if tab not in ("admin", "secretary"):
                return redirect(url_for("users", tab=tab))
            # The role is fixed by the tab, never taken from the form, so it
            # cannot be tampered with - same rule as the PHP page.
            role = "admin" if tab == "admin" else "secretary"
            f = request.form
            username = f.get("username", "").strip()
            full_name = f.get("full_name", "").strip()
            email = f.get("email", "").strip() or None
            password = f.get("password", "")
            bid = None if role == "admin" else f.get("barangay_id", type=int)
            err = None
            if not username or not full_name or not password:
                err = "Username, full name and password are all required."
            elif len(password) < 8:
                err = "Password must be at least 8 characters."
            elif role == "secretary" and not bid:
                err = "Please select a barangay for the secretary."
            elif c.execute("SELECT 1 FROM users WHERE deleted_at IS NULL"
                           " AND username = ?", (username,)).fetchone():
                err = "That username is already taken. Please choose another."
            elif email and c.execute("SELECT 1 FROM users WHERE deleted_at IS NULL"
                                     " AND email = ?", (email,)).fetchone():
                err = "That email address is already in use."
            if err:
                session["create_error"] = err
                return redirect(url_for("users", tab=tab))
            cur = c.execute(
                """INSERT INTO users (username, email, password, full_name, role,
                   barangay_id, status, created_at) VALUES (?,?,?,?,?,?,'active',?)""",
                (username, email, A.hash_password(password), full_name, role, bid,
                 datetime.now().isoformat(timespec="seconds")))
            c.commit()
            A.log_access(c, "user_create", "user", cur.lastrowid)
            return redirect(url_for("users", tab=tab, notice="created"))

        if action in STATUS_FOR and uid:
            new = STATUS_FOR[action]
            c.execute("UPDATE users SET status = ? WHERE id = ?", (new, uid))
            c.commit()
            A.log_access(c, "user_status_" + action, "user", uid)
            land = tab
            if action in ("approve", "activate"):
                row = c.execute("SELECT role FROM users WHERE id = ?", (uid,)).fetchone()
                if row and row["role"] in USER_TABS:
                    land = row["role"]
            return redirect(url_for("users", tab=land, notice=action))

        if action == "delete" and uid:
            if uid == me["id"]:
                return redirect(url_for("users", tab=tab))
            c.execute("UPDATE users SET deleted_at = ? WHERE id = ?",
                      (datetime.now().isoformat(timespec="seconds"), uid))
            c.commit()
            A.log_access(c, "user_delete", "user", uid)
            return redirect(url_for("users", tab=tab, notice="deleted"))

        if action == "restore" and uid:
            c.execute("UPDATE users SET deleted_at = NULL WHERE id = ?"
                      " AND deleted_at IS NOT NULL", (uid,))
            c.commit()
            A.log_access(c, "user_restored", "user", uid)
            return redirect(url_for("users", tab="deleted", notice="restored"))

        if action == "reset" and uid:
            plain = issue_reset_token(c, uid, me["id"])
            A.log_access(c, "user_reset_link_shown", "user", uid)
            session["reset_link"] = url_for("reset_password", token=plain)
            return redirect(url_for("users", tab=tab))

        return redirect(url_for("users", tab=tab))

    # tab badge counts
    counts = {k: 0 for k in USER_TABS}
    for r in c.execute("SELECT role, status, COUNT(*) n FROM users"
                       " WHERE deleted_at IS NULL GROUP BY role, status"):
        for key, (_, role, statuses, _d) in USER_TABS.items():
            if role is not None and role != r["role"]:
                continue
            if r["status"] not in statuses:
                continue
            counts[key] += r["n"]
    # the signed-in administrator is not listed in its own tabs
    counts["admin"] = max(0, counts["admin"] - 1)
    counts["approved"] = max(0, counts["approved"] - 1)
    counts["deleted"] = c.execute(
        "SELECT COUNT(*) FROM users WHERE deleted_at IS NOT NULL AND id <> ?",
        (me["id"],)).fetchone()[0]

    _label, role_v, statuses, is_deleted = USER_TABS[tab]
    sql = """SELECT u.*, b.name AS barangay_name FROM users u
             LEFT JOIN barangay b ON b.id = u.barangay_id WHERE 1=1"""
    args = []
    if is_deleted:
        sql += " AND u.deleted_at IS NOT NULL"
    else:
        sql += " AND u.deleted_at IS NULL AND u.status IN (%s)" % ",".join("?" * len(statuses))
        args += statuses
    if role_v:
        sql += " AND u.role = ?"
        args.append(role_v)
    if tab in ("admin", "approved", "deleted"):
        sql += " AND u.id <> ?"
        args.append(me["id"])
    search = request.args.get("q", "").strip()
    if search:
        sql += " AND (u.username LIKE ? OR u.full_name LIKE ?)"
        args += [f"%{search}%"] * 2
    rows = c.execute(sql + " ORDER BY u.id", args).fetchall()

    return render_template(
        "users.html", rows=rows, tabs=USER_TABS, tab=tab, counts=counts,
        notice=USER_NOTICES.get(request.args.get("notice", "")),
        create_error=session.pop("create_error", None),
        reset_link=session.pop("reset_link", None), q=search,
        barangays=c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall())


@app.route("/users/<int:uid>/edit", methods=["GET", "POST"])
@A.require_role("admin")
def user_edit(uid):
    """Mirrors admin/user_edit.php: a blank password keeps the current one."""
    c = db()
    row = c.execute("SELECT * FROM users WHERE id = ? AND deleted_at IS NULL",
                    (uid,)).fetchone()
    if row is None:
        abort(404, "User not found.")
    error = None
    if request.method == "POST":
        f = request.form
        username = f.get("username", "").strip()
        full_name = f.get("full_name", "").strip()
        role = f.get("role") if f.get("role") in A.ROLE_LABELS else row["role"]
        pw = f.get("password", "")
        bid = None if role == "admin" else f.get("barangay_id", type=int)
        admins_left = c.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'"
            " AND deleted_at IS NULL").fetchone()[0]
        if not username or not full_name:
            error = "Username and full name are required."
        elif uid == A.current_user()["id"] and role != row["role"]:
            # one administrator demoting themselves locks everyone out of
            # Users and Barangays with no way back through the interface
            error = ("You cannot change your own role. Ask another administrator"
                     " to do it.")
        elif row["role"] == "admin" and role != "admin" and admins_left <= 1:
            error = ("This is the last administrator. Promote another account"
                     " first, or the system would be left with none.")
        elif pw and len(pw) < 8:
            error = ("Password must be at least 8 characters, or leave it blank "
                     "to keep the current one.")
        else:
            if pw:
                c.execute("""UPDATE users SET username=?, full_name=?, role=?,
                             barangay_id=?, password=? WHERE id=?""",
                          (username, full_name, role, bid, A.hash_password(pw), uid))
            else:
                c.execute("""UPDATE users SET username=?, full_name=?, role=?,
                             barangay_id=? WHERE id=?""",
                          (username, full_name, role, bid, uid))
            c.commit()
            A.log_access(c, "user_edited", "user", uid)
            flash("Account updated.")
            return redirect(url_for("users"))
        row = dict(row)
        row.update({"username": username, "full_name": full_name,
                    "role": role, "barangay_id": bid})
    return render_template(
        "user_edit.html", r=row, error=error,
        barangays=c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall())


# ------------------------------------------------------- resident accounts
@app.route("/resident-accounts", methods=["GET", "POST"])
@A.require_staff
def resident_accounts():
    """Resident registrations awaiting a decision, and the accounts already
    decided. Mirrors secretary/resident_accounts.php: a secretary may only act
    on resident accounts of their own barangay.
    """
    c = db()
    me = A.current_user()
    view_bid = scope_bid()
    if view_bid is None and not is_admin():
        abort(403, "Your account is not assigned to a barangay yet.")
    if view_bid is None:
        first = c.execute("SELECT id FROM barangay ORDER BY id LIMIT 1").fetchone()
        view_bid = first["id"] if first else None

    if request.method == "POST":
        action = request.form.get("action", "")
        uid = request.form.get("id", type=int)
        target = c.execute(
            "SELECT * FROM users WHERE id = ? AND deleted_at IS NULL", (uid,)).fetchone()
        if target is None:
            abort(404, "Account not found.")
        # A secretary may only touch resident accounts of their own barangay.
        if target["role"] != "resident" or (
                not is_admin() and target["barangay_id"] != me["barangay_id"]):
            A.log_access(c, "resident_account_denied:" + action, "user", uid, "denied")
            abort(403, "You can only manage resident accounts in your own barangay.")
        back = url_for("resident_accounts",
                       barangay_id=request.form.get("barangay_id", type=int))
        if action in STATUS_FOR:
            c.execute("UPDATE users SET status = ? WHERE id = ? AND role = 'resident'",
                      (STATUS_FOR[action], uid))
            c.commit()
            A.log_access(c, "resident_" + action, "user", uid)
            flash({"approve": "Resident account approved - the resident can now sign in.",
                   "activate": "Resident account reactivated.",
                   "reject": "Registration rejected - that account cannot sign in.",
                   "suspend": "Resident account suspended."}[action])
        elif action == "reset":
            plain = issue_reset_token(c, uid, me["id"])
            A.log_access(c, "resident_reset_link_shown", "user", uid)
            session["reset_link"] = url_for("reset_password", token=plain)
        return redirect(back)

    base = """SELECT u.id, u.username, u.full_name, u.status, u.created_at, u.email,
                     r.id AS resident_id, r.first_name, r.middle_name, r.last_name,
                     r.suffix, r.birthdate, r.photo
                FROM users u
                LEFT JOIN resident r ON r.id = u.resident_id
               WHERE u.deleted_at IS NULL AND u.role = 'resident'
                 AND u.barangay_id = ?"""
    pending = c.execute(
        base + " AND u.status = 'pending' ORDER BY u.created_at, u.id", (view_bid,)
    ).fetchall()
    accounts = c.execute(
        base + " AND u.status <> 'pending' ORDER BY u.created_at DESC, u.id DESC",
        (view_bid,)).fetchall()
    return render_template(
        "resident_accounts.html", pending=pending, accounts=accounts,
        view_bid=view_bid, reset_link=session.pop("reset_link", None),
        all_barangays=(c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall()
                       if is_admin() else None))


@app.route("/document-logos", methods=["GET", "POST"])
@A.require_staff
def document_logos():
    """The images printed on a barangay's certificates.

    A secretary manages their own barangay's logos only. An administrator may
    open any barangay with ?barangay_id= (for support), as the PHP allows.
    Mirrors secretary/document_logos.php.
    """
    c = db()
    me = A.current_user()
    bid = scope_bid()
    if bid is None:
        if not is_admin():
            abort(403, "Your account is not assigned to a barangay yet.")
        first = c.execute("SELECT id FROM barangay ORDER BY name LIMIT 1").fetchone()
        bid = first["id"] if first else 0
    brgy = c.execute("SELECT * FROM barangay WHERE id = ?", (bid,)).fetchone()
    if brgy is None:
        abort(404, "That barangay does not exist.")
    slug = logo_slug(brgy["name"])

    if request.method == "POST":
        slot = request.form.get("slot", "")
        action = request.form.get("action", "")
        if slot not in LOGO_SLOTS:
            flash("Unknown logo.")
        elif action == "upload":
            problem = save_logo_upload(request.files.get("logo"), bid, slot)
            if problem is None:
                A.log_access(c, "logo_upload_" + slot, "barangay", bid)
                flash("%s saved. New certificates use it from now on."
                      % LOGO_SLOTS[slot][0])
            else:
                flash(problem)
        elif action == "remove":
            f = logo_upload_path(bid, slot)
            if f.is_file():
                f.unlink()
                f.with_suffix(".json").unlink(missing_ok=True)
                A.log_access(c, "logo_remove_" + slot, "barangay", bid)
                flash("%s removed." % LOGO_SLOTS[slot][0])
        return redirect(url_for("document_logos",
                                barangay_id=bid if is_admin() else None))

    got = {k: brgy_logo(bid, slug, k) for k in LOGO_SLOTS}
    return render_template(
        "document_logos.html", brgy=brgy, slots=LOGO_SLOTS, logos=got,
        has_builtin={k: bool(logo_builtin_rel(slug, k)) and
                     (BASE / "static" / "assets" / "img" /
                      (logo_builtin_rel(slug, k) or "x")).is_file()
                     for k in LOGO_SLOTS},
        preview=barangay_logos(brgy), view_bid=bid,
        all_barangays=c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall()
        if is_admin() else None)


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    """Redeem a one-time reset link issued from the Users or Resident accounts
    page. Single use, one hour to use it."""
    c = db()
    token = request.values.get("token", "")
    row = c.execute(
        "SELECT * FROM password_reset WHERE token = ? AND used_at IS NULL",
        (hashlib.sha256(token.encode()).hexdigest(),)).fetchone() if token else None
    if row is None or row["expires_at"] < datetime.now().isoformat(timespec="seconds"):
        return auth_page("reset_password.html", "Reset password",
                         "That link is no longer usable.", bad=True), 400
    error = None
    if request.method == "POST":
        pw = request.form.get("password", "")
        if len(pw) < 8:
            error = "Password must be at least 8 characters."
        elif pw != request.form.get("confirm", ""):
            error = "The two passwords do not match."
        else:
            c.execute("UPDATE users SET password = ? WHERE id = ?",
                      (A.hash_password(pw), row["user_id"]))
            c.execute("UPDATE password_reset SET used_at = ? WHERE id = ?",
                      (datetime.now().isoformat(timespec="seconds"), row["id"]))
            c.commit()
            A.log_access(c, "password_reset_used", "user", row["user_id"])
            return redirect(url_for("login", reset=1))
    return auth_page("reset_password.html", "Reset password",
                     "Choose a new password for your account.",
                     token=token, error=error)


# ------------------------------------------------- RBI Form C (DILG)
# The semestral Monitoring Report every barangay submits to the DILG through
# the C/MLGOO, for encoding into BIS-BPS. Computed live from the records; the
# barangay fills in nothing by hand.

RBI_BRACKETS = [
    ("Under 5 Years Old", 0, 4),
    ("5 - 9 Years Old", 5, 9),
    ("10 - 14 Years Old", 10, 14),
    ("15 - 19 Years Old", 15, 19),
    ("20 - 24 Years Old", 20, 24),
    ("25 - 29 Years Old", 25, 29),
    ("30 - 34 Years Old", 30, 34),
    ("35 - 39 Years Old", 35, 39),
    ("40 - 44 Years Old", 40, 44),
    ("45 - 49 Years Old", 45, 49),
    ("50 - 54 Years Old", 50, 54),
    ("55 - 59 Years Old", 55, 59),
    ("60 - 64 Years Old", 60, 64),
    ("65 - 69 Years Old", 65, 69),
    ("70 - 74 Years Old", 70, 74),
    ("75 - 79 Years Old", 75, 79),
    ("80 Years Old and Above", 80, 200),
]


def semester_end(year, semester):
    """Last day of the semester - the date the report speaks as of."""
    return date(year, 6, 30) if semester == 1 else date(year, 12, 31)


def age_on(birthdate, on):
    """Whole years old on a given date."""
    try:
        b = date.fromisoformat(str(birthdate)[:10])
    except ValueError:
        return None
    years = on.year - b.year
    if (on.month, on.day) < (b.month, b.day):
        years -= 1
    return years


def rbi_counts(rows, asof):
    """Every male/female/total figure RBI Form C asks for."""
    def cell():
        return {"male": 0, "female": 0, "total": 0}

    def add(c, sex):
        c["male" if sex == "M" else "female"] += 1
        c["total"] += 1

    brackets = [dict(label=lbl, **cell()) for lbl, _, _ in RBI_BRACKETS]
    ind = {k: cell() for k in (
        "labor_force", "unemployed", "osy_6_14", "osy_15_24", "pwd", "ofw",
        "solo_parent", "ip", "single", "married", "filipino", "foreigner")}

    for r in rows:
        sex = r["sex"]
        age = age_on(r["birthdate"], asof)
        if age is None or age < 0:
            continue
        for i, (_, lo, hi) in enumerate(RBI_BRACKETS):
            if lo <= age <= hi:
                add(brackets[i], sex)
                break

        emp = (r["employment_status"] or "").strip()
        if emp in ("employed", "unemployed"):
            add(ind["labor_force"], sex)
        if emp == "unemployed":
            add(ind["unemployed"], sex)
        if not r["is_student"]:
            if 6 <= age <= 14:
                add(ind["osy_6_14"], sex)
            elif 15 <= age <= 24:
                add(ind["osy_15_24"], sex)
        if r["is_pwd"]:
            add(ind["pwd"], sex)
        if r["is_ofw"]:
            add(ind["ofw"], sex)
        if r["is_solo_parent"]:
            add(ind["solo_parent"], sex)
        if r["is_ip"]:
            add(ind["ip"], sex)
        civil = (r["civil_status"] or "").strip().lower()
        if civil == "single":
            add(ind["single"], sex)
        elif civil == "married":
            add(ind["married"], sex)
        if (r["citizenship"] or "Filipino").strip().lower() == "foreigner":
            add(ind["foreigner"], sex)
        else:
            add(ind["filipino"], sex)

    return brackets, ind


@app.route("/reports/rbi")
@A.require_staff
def rbi_form_c():
    c = db()
    today = date.today()
    year = request.args.get("year", type=int) or today.year
    semester = 2 if request.args.get("semester", type=int) == 2 else 1
    if not request.args.get("semester") and today.month > 6:
        semester = 2
    asof = semester_end(year, semester)

    bid = scope_bid()
    if not bid:
        # An administrator picks one; default to the first barangay, since the
        # DILG form is filed per barangay, never as a municipal total.
        bid = c.execute(
            "SELECT id FROM barangay ORDER BY name LIMIT 1").fetchone()[0]
    b = c.execute("SELECT * FROM barangay WHERE id = ?", (bid,)).fetchone()

    rows = c.execute(
        """SELECT sex, birthdate, civil_status, is_student, is_pwd, is_ip,
                  employment_status, is_ofw, is_solo_parent, citizenship
             FROM resident
            WHERE barangay_id = ? AND archived = 0
              AND (created_at = '' OR date(created_at) <= ?)""",
        (bid, asof.isoformat())).fetchall()

    brackets, ind = rbi_counts(rows, asof)
    inhabitants = sum(x["total"] for x in brackets)

    households = c.execute(
        """SELECT COUNT(*) FROM household
            WHERE barangay_id = ? AND deleted_at IS NULL
              AND (created_at = '' OR date(created_at) <= ?)""",
        (bid, asof.isoformat())).fetchone()[0]
    families = c.execute(
        """SELECT COUNT(*) FROM (
             SELECT DISTINCT household_id, family_no FROM resident
              WHERE barangay_id = ? AND archived = 0 AND household_id IS NOT NULL
                AND (created_at = '' OR date(created_at) <= ?))""",
        (bid, asof.isoformat())).fetchone()[0]

    me = A.current_user()
    barangays = c.execute("SELECT id, name FROM barangay ORDER BY name").fetchall() \
        if me["role"] == "admin" else []

    A.log_access(c, "rbi_form_c_viewed", "barangay", bid)
    return render_template(
        "rbi_form_c.html", b=b, brackets=brackets, ind=ind,
        inhabitants=inhabitants, households=households, families=families,
        year=year, semester=semester, asof=asof, barangays=barangays,
        years=range(today.year, today.year - 6, -1),
        prepared_by=(me["full_name"] or me["username"]))


# ------------------------------------------------------- yearly snapshots
@app.route("/yearly")
@A.require_staff
def yearly():
    c = db()
    year = request.args.get("year", type=int) or date.today().year
    bid = scope_bid()
    sql = """SELECT y.*, COALESCE(b.name, 'All barangays') AS barangay_name
               FROM barangay_yearly_stats y
               LEFT JOIN barangay b ON b.id = y.barangay_id
              WHERE y.stat_year = ?"""
    args = [year]
    if bid:
        sql += " AND y.barangay_id = ?"
        args.append(bid)
    rows = c.execute(sql + " ORDER BY y.barangay_id", args).fetchall()
    years = [r[0] for r in c.execute(
        "SELECT DISTINCT stat_year FROM barangay_yearly_stats ORDER BY stat_year DESC")]
    return render_template("yearly.html", rows=rows, year=year, years=years)


@app.route("/yearly/capture", methods=["POST"])
@A.require_staff
def yearly_capture():
    """Recompute and store one snapshot row per barangay for the chosen year.

    Mirrors admin/yearly_capture.php. Re-running for the same year overwrites
    that year's snapshot. An administrator also writes the barangay_id = 0
    all-barangays aggregate; a secretary writes only their own barangay's row
    and never touches the aggregate.
    """
    c = db()
    me = A.current_user()
    year = request.form.get("year", type=int) or 0
    if year < 2000 or year > date.today().year:
        abort(400, "Invalid year to capture.")

    scope = None if is_admin() else me["barangay_id"]
    if not is_admin() and not scope:
        abort(400, "No barangay is assigned to your account.")

    blank = dict(residents=0, households=0, students=0, pwd=0, seniors=0,
                 male=0, female=0, documents=0, blotters=0)
    stats = {}

    def touch(bid):
        return stats.setdefault(int(bid), dict(blank))

    y = str(year)
    for r in c.execute(
            """SELECT barangay_id,
                      COUNT(*) residents,
                      SUM(is_student) students,
                      SUM(is_pwd) pwd,
                      SUM(CASE WHEN CAST(strftime('%Y','now') AS INTEGER)
                               - CAST(strftime('%Y', birthdate) AS INTEGER) >= 60
                          THEN 1 ELSE 0 END) seniors,
                      SUM(CASE WHEN sex = 'M' THEN 1 ELSE 0 END) male,
                      SUM(CASE WHEN sex = 'F' THEN 1 ELSE 0 END) female
                 FROM resident
                WHERE archived = 0 AND substr(created_at, 1, 4) = ?
             GROUP BY barangay_id""", (y,)):
        row = touch(r["barangay_id"])
        for k in ("residents", "students", "pwd", "seniors", "male", "female"):
            row[k] = int(r[k] or 0)

    for r in c.execute(
            """SELECT barangay_id, COUNT(*) n FROM household
                WHERE deleted_at IS NULL AND substr(created_at, 1, 4) = ?
             GROUP BY barangay_id""", (y,)):
        touch(r["barangay_id"])["households"] = r["n"]

    for r in c.execute(
            """SELECT barangay_id, COUNT(*) n FROM document_request
                WHERE substr(requested_on, 1, 4) = ? GROUP BY barangay_id""", (y,)):
        touch(r["barangay_id"])["documents"] = r["n"]

    for r in c.execute(
            """SELECT barangay_id, COUNT(*) n FROM blotter
                WHERE substr(filed_on, 1, 4) = ? GROUP BY barangay_id""", (y,)):
        touch(r["barangay_id"])["blotters"] = r["n"]

    if scope is not None:
        stats = {scope: stats.get(scope, dict(blank))}
    else:
        agg = dict(blank)
        for v in stats.values():
            for k in blank:
                agg[k] += v[k]
        stats[0] = agg

    now = datetime.now().isoformat(timespec="seconds")
    for bid, v in stats.items():
        c.execute(
            """INSERT INTO barangay_yearly_stats
                 (stat_year, barangay_id, residents, households, students, pwd,
                  seniors, male, female, documents, blotters, captured_at, captured_by)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(stat_year, barangay_id) DO UPDATE SET
                 residents=excluded.residents, households=excluded.households,
                 students=excluded.students, pwd=excluded.pwd, seniors=excluded.seniors,
                 male=excluded.male, female=excluded.female,
                 documents=excluded.documents, blotters=excluded.blotters,
                 captured_at=excluded.captured_at, captured_by=excluded.captured_by""",
            (year, bid, v["residents"], v["households"], v["students"], v["pwd"],
             v["seniors"], v["male"], v["female"], v["documents"], v["blotters"],
             now, me["id"]))
    c.commit()
    A.log_access(c, "yearly_stats_captured", "year", year)
    saved = len(stats) - 1 if scope is None else len(stats)
    flash(f"Yearly snapshot for {year} captured - {saved} barangay record(s) saved.")
    return redirect(url_for("yearly", year=year))


# ----------------------------------------------------------------- themes
# Same list, ids and swatches as partials/theme.php. The colours themselves
# already live in assets/css/style.css: :root is Barangay Teal (applied when
# <html> carries no data-theme) and every other theme is an
# html[data-theme="<id>"] block. The first entry is the default.
THEMES = {
    "mist":     ("Mist Blue",     ["#E5EBF4", "#F0F4F9", "#192C48"]),
    "slate":    ("Slate Grey",    ["#E7ECF2", "#F1F4F7", "#1C2533"]),
    "paper":    ("Warm Paper",    ["#F0ECE5", "#F9F6F2", "#2F241D"]),
    "sage":     ("Soft Sage",     ["#E6EDE9", "#F2F6F4", "#173028"]),
    "lavender": ("Lavender",      ["#EEEAF4", "#F8F5FB", "#281B34"]),
    "midnight": ("Midnight Blue", ["#0A111E", "#111827", "#101D32"]),
    "graphite": ("Graphite",      ["#0F1011", "#141516", "#08090A"]),
    "teal":     ("Barangay Teal", ["#F5F7FA", "#FFFFFF", "#063C46"]),
}
BASE_THEME = "teal"      # the stylesheet's own palette: no data-theme attribute
DEFAULT_THEME = "mist"   # what a first visit opens in, as theme.php does


def theme_boot_script(user_id=0):
    """The inline <head> script from bms_theme_boot_script(): applies the saved
    theme before the page paints, so it never flashes the default one first.

    The choice lives in localStorage, like the PHP:
      bms.theme            this browser's last theme (what the sign-in page shows)
      bms.theme:<userId>   each account's own, so people sharing a PC each get
                           their theme back when they sign in
    """
    from markupsafe import Markup
    ids = json.dumps(list(THEMES))
    return Markup(
        '<script>(function(){var k="bms.theme",u=%d,t=null,ok=%s;'
        'try{if(u){t=localStorage.getItem(k+":"+u);}if(!t){t=localStorage.getItem(k);}}catch(e){}'
        'if(!t||ok.indexOf(t)===-1){t=%s;}'
        'if(t!==%s){document.documentElement.setAttribute("data-theme",t);}})();</script>'
        % (int(user_id or 0), ids, json.dumps(DEFAULT_THEME), json.dumps(BASE_THEME)))


# ------------------------------------------------------------ app shell
# Icon paths lifted from partials/header.php so the sidebar looks the same.
ICONS = {
    "home": '<path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>',
    "users": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "user-plus": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" x2="19" y1="8" y2="14"/><line x1="22" x2="16" y1="11" y2="11"/>',
    "file-text": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/><line x1="16" x2="8" y1="17" y2="17"/>',
    "clipboard": '<rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>',
    "map": '<path d="M15 5.764v15"/><path d="M9 3.236v15"/><path d="M14.106 5.553a2 2 0 0 0 1.788 0l3.659-1.83A1 1 0 0 1 21 4.619v12.764a1 1 0 0 1-.553.894l-4.553 2.277a2 2 0 0 1-1.788 0l-4.212-2.106a2 2 0 0 0-1.788 0l-3.659 1.83A1 1 0 0 1 3 19.381V6.618a1 1 0 0 1 .553-.894l4.553-2.277a2 2 0 0 1 1.788 0z"/>',
    "shield": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    "log-out": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/>',
    "menu": '<line x1="4" x2="20" y1="6" y2="6"/><line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="18" y2="18"/>',
    "bell": '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    "chevron-right": '<path d="m9 18 6-6-6-6"/>',
    "alert-triangle": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    "house": '<path d="M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8"/><path d="M3 10a2 2 0 0 1 .709-1.528l7-5.999a2 2 0 0 1 2.582 0l7 5.999A2 2 0 0 1 21 10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "file-plus": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/><polyline points="14 2 14 8 20 8"/><line x1="12" x2="12" y1="12" y2="18"/><line x1="9" x2="15" y1="15" y2="15"/>',
    "trending-up": '<polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/>',
    "user": '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    "accessibility": '<circle cx="16" cy="4" r="1"/><path d="m18 19 1-7-6 1"/><path d="m5 8 3-3 5.5 3-2.36 3.5"/><path d="M4.24 14.5a5 5 0 0 0 6.88 6"/><path d="M13.76 17.5a5 5 0 0 0-6.88-6"/>',
    "graduation-cap": '<path d="M21.42 10.922a1 1 0 0 0-.019-1.838L12.83 5.18a2 2 0 0 0-1.66 0L2.6 9.08a1 1 0 0 0 0 1.832l8.57 3.908a2 2 0 0 0 1.66 0z"/><path d="M22 10v6"/><path d="M6 12.5V16a6 3 0 0 0 12 0v-3.5"/>',
    "leaf": '<path d="M11 20A7 7 0 0 1 9.8 6.1C15.5 5 17 4.48 19 2c1 2 2 4.18 2 8 0 5.5-4.78 10-10 10Z"/><path d="M2 21c0-3 1.85-5.36 5.08-6C9.5 14.52 12 13 13 12"/>',
    "wallet": '<path d="M19 7V4a1 1 0 0 0-1-1H5a2 2 0 0 0 0 4h15a1 1 0 0 1 1 1v4h-3a2 2 0 0 0 0 4h3a1 1 0 0 0 1-1v-2a1 1 0 0 0-1-1"/><path d="M3 5v14a2 2 0 0 0 2 2h15a1 1 0 0 0 1-1v-4"/>',
    "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "inbox": '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
    "check-circle": '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
    "arrow-right": '<line x1="5" x2="19" y1="12" y2="12"/><polyline points="12 5 19 12 12 19"/>',
    "palette": '<circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 11.996 2z"/>',
    "check": '<polyline points="20 6 9 17 4 12"/>',
    "male": '<circle cx="10" cy="14" r="5.5"/><line x1="14.2" y1="9.8" x2="20.5" y2="3.5"/><polyline points="15 3.5 20.5 3.5 20.5 9"/>',
    "female": '<circle cx="12" cy="8.5" r="5.5"/><line x1="12" y1="14" x2="12" y2="21"/><line x1="8.5" y1="18" x2="15.5" y2="18"/>',
    "upload": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>',
    "image": '<rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>',
    "building": '<path d="M6 22V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v18Z"/><path d="M6 12H4a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2"/><path d="M18 9h2a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-2"/><path d="M10 6h4"/><path d="M10 10h4"/><path d="M10 14h4"/><path d="M10 18h4"/>',
}


def icon(name, cls="ico"):
    from markupsafe import Markup
    return Markup(
        '<svg class="%s" viewBox="0 0 24 24" width="20" height="20" fill="none"'
        ' stroke="currentColor" stroke-width="1.8" stroke-linecap="round"'
        ' stroke-linejoin="round" aria-hidden="true" focusable="false">%s</svg>'
        % (cls, ICONS.get(name, "")))


# Page titles and the sidebar group each endpoint belongs to, so the top bar
# can say where you are, exactly as the PHP breadcrumb does.
PAGE_TITLES = {
    "dashboard": "Dashboard", "residents": "Residents",
    "resident_form": "Resident", "households": "Households",
    "documents": "Document Requests", "document_new": "New Request",
    "document_print": "Certificate", "blotters": "Blotter Records",
    "blotter_new": "New Blotter", "blotter_kp7": "KP Form 7",
    "barangays": "Barangays", "users": "Users", "user_edit": "Edit User",
    "resident_accounts": "Resident Accounts", "yearly": "Yearly Snapshot",
    "document_logos": "Document Logos",
    "my_dashboard": "My Dashboard", "my_profile": "My Profile",
    "my_document_request": "Request Document",
    "my_blotter_request": "File a Blotter",
    "reset_password": "Set a New Password",
}


def nav_groups():
    """The sidebar, grouped exactly as partials/header.php groups it."""
    u = A.current_user()
    if not u:
        return {}
    if u["role"] == "resident":
        return {
            "My account": [
                ("my_dashboard", "My Dashboard", "home"),
                ("my_profile", "My Profile", "user"),
            ],
            "Requests": [
                ("my_document_request", "Request Document", "file-plus"),
                ("my_blotter_request", "File a Blotter", "alert-triangle"),
            ],
        }
    groups = {
        "Main": [
            ("dashboard", "Dashboard", "home"),
            ("residents", "Residents", "users"),
            ("households", "Households", "house"),
            ("resident_form", "New Resident", "user-plus"),
        ],
        "Management": [
            ("documents", "Document Requests", "file-text"),
            ("blotters", "Blotter Records", "clipboard"),
            ("yearly", "Yearly Snapshot", "trending-up"),
            ("rbi_form_c", "RBI Form C", "file-text"),
        ],
    }
    if u["role"] == "admin":
        groups["Administration"] = [
            ("barangays", "Barangays", "map"),
            ("users", "Users", "shield"),
            ("document_logos", "Document Logos", "image"),
        ]
    else:
        groups["My barangay"] = [
            ("resident_accounts", "Resident Accounts", "shield"),
            ("document_logos", "Document Logos", "image"),
        ]
    return groups


@app.context_processor
def inject_shell():
    u = A.current_user()
    initials = ""
    pending = 0
    if u:
        for part in (u["full_name"] or "U").split():
            if part:
                initials += part[0].upper()
        initials = initials[:2] or "U"
        c = db()
        if u["role"] == "resident":
            pending = c.execute(
                "SELECT COUNT(*) FROM document_request WHERE resident_id = ?"
                " AND status IN ('Pending','Processing')",
                (u["resident_id"],)).fetchone()[0]
        else:
            w, wa = brgy_where()
            pending = c.execute(
                "SELECT COUNT(*) FROM document_request WHERE status = 'Pending'" + w,
                wa).fetchone()[0]
    my_photo = None
    if u and u["role"] == "resident" and u["resident_id"]:
        row = db().execute("SELECT photo FROM resident WHERE id = ?",
                           (u["resident_id"],)).fetchone()
        my_photo = row["photo"] if row else None
    return {"icon": icon, "nav_groups": nav_groups(), "initials": initials,
            "themes": THEMES, "theme_boot": theme_boot_script(u["id"] if u else 0),
            "user_id": u["id"] if u else 0,
            "pending_notice": pending, "my_photo": my_photo,
            "initials_of": initials_of,
            "page_title": PAGE_TITLES.get(request.endpoint, "Overview")}


if __name__ == "__main__":
    if not DB.exists():
        print("No database yet — run:  python seed.py")
    app.run(host="127.0.0.1", port=5055, debug=False)
