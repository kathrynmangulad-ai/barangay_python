"""Authentication and roles — mirrors includes/auth.php from the PHP system."""
from __future__ import annotations

import hashlib
import secrets
from functools import wraps

from flask import abort, g, redirect, render_template, request, session, url_for

ROLE_LABELS = {
    "admin": "System Administrator",
    "secretary": "Barangay Secretary",
    "resident": "Resident",
}


def hash_password(raw, salt=None):
    """PBKDF2, stored as pbkdf2$<salt>$<hex>. The PHP side uses password_hash();
    this is the Python equivalent and is not interchangeable with it."""
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", raw.encode(), salt.encode(), 200_000)
    return f"pbkdf2${salt}${dk.hex()}"


def verify_password(raw: str, stored: str) -> bool:
    try:
        scheme, salt, _ = stored.split("$", 2)
    except ValueError:
        return False
    if scheme != "pbkdf2":
        return False
    return secrets.compare_digest(hash_password(raw, salt), stored)


def current_user():
    return getattr(g, "user", None)


def current_role():
    u = current_user()
    return u["role"] if u else None


def role_label(role=None):
    role = role or current_role()
    return ROLE_LABELS.get(role, (role or "").title())


def log_access(db, action, target=None, target_id=None, result="allowed"):
    from datetime import datetime
    u = current_user()
    db.execute(
        "INSERT INTO access_log (user_id, action, target, target_id, result, at)"
        " VALUES (?,?,?,?,?,?)",
        (u["id"] if u else None, action, target, target_id, result,
         datetime.now().isoformat(timespec="seconds")))
    db.commit()


def require_login(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not current_user():
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapped


def require_role(*allowed):
    """Mirrors require_role(): a resident with no linked record is refused."""
    def deco(view):
        @wraps(view)
        @require_login
        def wrapped(*a, **kw):
            u = current_user()
            if u["role"] == "resident" and u["resident_id"] is None:
                abort(403, "Your resident account is not yet linked to a resident "
                           "record. Please contact your barangay secretary.")
            if u["role"] not in allowed:
                abort(403)
            return view(*a, **kw)
        return wrapped
    return deco


require_staff = require_role("admin", "secretary")
