"""Seed demo logins. Run after seed.py:  python seed_users.py

Demo accounts only. These are sample credentials for a local copy holding
invented data. Never reuse them anywhere real.
"""
from __future__ import annotations
import sqlite3
from datetime import datetime
from pathlib import Path

from auth import hash_password

BASE = Path(__file__).parent
DB = BASE / "brgy.db"


def main():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.executescript((BASE / "auth.sql").read_text())
    now = datetime.now().isoformat(timespec="seconds")

    brgys = c.execute("SELECT id, name FROM barangay ORDER BY id").fetchall()
    by_name = {b["name"]: b["id"] for b in brgys}
    # the demo staff sit in Centro Sur (the town centre, and the one barangay
    # whose Punong Barangay the PHP seed records); the second secretary
    # elsewhere, so the barangay scoping is visible
    b1 = by_name.get("CENTRO SUR", brgys[0]["id"])
    b2 = by_name.get("ABARIONGAN RUAR", brgys[1]["id"])

    # Resident logins are tied to a real seeded resident, as the PHP side requires:
    # require_role() refuses a resident account with no linked record.
    heads = c.execute(
        "SELECT id, first_name, last_name, barangay_id FROM resident"
        " WHERE is_head = 1 ORDER BY id").fetchall()
    h1 = next(h for h in heads if h["barangay_id"] == b1)
    h2 = next(h for h in heads if h["barangay_id"] == b1 and h["id"] != h1["id"])
    h3 = next(h for h in heads if h["barangay_id"] == b2)

    def full(h):
        return f"{h['first_name']} {h['last_name']}"

    # username, password, full name, role, barangay, linked resident, status
    accounts = [
        ("admin",      "admin123",     "Juan D. Rivera",   "admin",     None, None,     "active"),
        ("secretary",  "secretary123", "Maria L. Santos",  "secretary", b1,   None,     "active"),
        ("resident",   "resident123",  full(h1),           "resident",  b1,   h1["id"], "active"),
        # extra rows so the Users and Resident accounts pages have something to act on
        ("secretary2", "secretary123", "Elena V. Battung", "secretary", b2,   None,     "active"),
        ("resident2",  "resident123",  full(h2),           "resident",  b1,   h2["id"], "pending"),
        ("resident3",  "resident123",  full(h3),           "resident",  b2,   h3["id"], "suspended"),
    ]

    for username, raw, name, role, bid, rid, status in accounts:
        c.execute(
            """INSERT INTO users (username, email, password, full_name, role,
               barangay_id, resident_id, status, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (username, f"{username}@example.test", hash_password(raw), name, role,
             bid, rid, status, now))
    c.commit()

    print("Demo logins created:")
    for username, raw, name, role, bid, _, status in accounts:
        where = next((b["name"] for b in brgys if b["id"] == bid), "all barangays")
        print(f"  {username:11} / {raw:13} {role:10} {status:10} {where}")
    c.close()


if __name__ == "__main__":
    main()
