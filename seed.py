"""Create brgy.db and fill it with invented sample data. Run:  python seed.py"""
from __future__ import annotations
import random
import sqlite3
from datetime import date, timedelta
from pathlib import Path

BASE = Path(__file__).parent
DB = BASE / "brgy.db"
random.seed(7)

FIRST_M = ["Jose", "Ramon", "Danilo", "Noel", "Elmer", "Rogelio", "Arnel", "Virgilio",
           "Bernardo", "Teodoro", "Marlon", "Rodel", "Efren", "Wilfredo", "Nestor"]
FIRST_F = ["Maria", "Corazon", "Lualhati", "Remedios", "Erlinda", "Luzviminda", "Rosario",
           "Imelda", "Perlita", "Marilou", "Josefina", "Nenita", "Divina", "Aurora"]
MIDDLE = ["Bautista", "Agcaoili", "Lorenzo", "Pascual", "Ramos", "Sagun", "Battung",
          "Cabbab", "Dulay", "Guzman", "Mabborang", "Taguinod"]
LAST = ["Alvarado", "Benigno", "Carbonell", "Dacanay", "Esguerra", "Fontanilla", "Gaspar",
        "Hernandez", "Ibanez", "Jimenez", "Lazaro", "Macalma", "Nuguid", "Ordonez"]
JOBS = ["Farmer", "Tricycle driver", "Sari-sari store owner", "Teacher", "Carpenter",
        "Fisherman", "Housekeeper", "Barangay health worker", "Student", "Seamstress",
        "Construction worker", "Retired", None]
PUROKS = ["Purok 1 - Centro", "Purok 2 - Riverside", "Purok 3 - Bagong Silang",
          "Purok 4 - San Isidro"]

# The 31 barangays of Sto. Nino, Cagayan, exactly as database/seed.sql lists
# them. Centro Sur carries the one Punong Barangay the PHP seed records; the
# rest are left blank until someone fills them in on the Barangays page.
BARANGAYS = [
    "ABARIONGAN RUAR", "ABARIONGAN UNEG", "BALAGAN", "BALANNI", "CABAYO",
    "CALAPANGAN", "CALASSITAN", "CAMPO", "CENTRO NORTE", "CENTRO SUR",
    "DUNGAO", "LATTAC", "LIPATAN", "LUBO", "MABITBITNONG", "MAPITAC",
    "MASICAL", "MATALAO", "NAG-UMA", "NAMUCCAYAN", "NUIG NORTE", "NUIG SUR",
    "PALUSAO", "SAN MANUEL", "SAN ROQUE", "SIDIRAN", "STA. FELICITAS",
    "STA. MARIA", "TABANG", "TAMUCCO", "VIRGINIA",
]
CAPTAINS = {"CENTRO SUR": "Benjie Vincent R. Pagurayan"}

# The town centre holds more households than the outlying barangays.
BIG = {"CENTRO SUR": 12, "CENTRO NORTE": 10, "SAN ROQUE": 8, "TAMUCCO": 7}

MUNICIPALITY = "Sto. Niño"
PROVINCE = "Cagayan"

DOC_TYPES = ["Barangay Clearance", "Business Clearance", "Barangay Permit",
             "Certificate of Residency", "Certificate of Indigency",
             "Certification of Good Moral", "Affidavit of Solo Parent",
             "Animal Travel Pass"]
PURPOSES = ["Employment requirement", "Scholarship application", "Business renewal",
            "Hospital assistance", "Police clearance requirement", "School enrolment",
            "Bank account opening", "SSS requirement", "Livelihood programme"]


def main():
    if DB.exists():
        DB.unlink()
    c = sqlite3.connect(DB)
    c.executescript((BASE / "schema.sql").read_text())

    brgy_ids = []
    for name in BARANGAYS:
        cur = c.execute(
            "INSERT INTO barangay (name, municipality, province, captain) VALUES (?,?,?,?)",
            (name, MUNICIPALITY, PROVINCE, CAPTAINS.get(name)))
        brgy_ids.append(cur.lastrowid)

    today = date.today()

    def a_day_in(month):
        """A date in the given month of the current year, never in the future."""
        d = date(today.year, month, min(random.randint(1, 28), 28))
        return min(d, today)

    # households, spread across the three barangays
    hh_ids = []          # (household_id, barangay_id, registration date)
    n = 0
    for bid, bname in zip(brgy_ids, BARANGAYS):
        for _ in range(BIG.get(bname, random.randint(2, 5))):
            n += 1
            purok = PUROKS[(n - 1) % len(PUROKS)]
            # spread the households over the twelve months, busier later in
            # the year, so the dashboard's monthly chart has a shape
            month = min(today.month, random.choice(
                [1, 2, 2, 3, 4, 4, 5, 6, 6, 7, 8, 8, 9, 10, 10, 11, 12, 12]))
            when = a_day_in(month).isoformat()
            cur = c.execute(
                """INSERT INTO household (number, purok, address, barangay_id, created_at)
                   VALUES (?,?,?,?,?)""",
                (f"HH-{n:03d}", purok, f"{n * 7} {purok.split(' - ')[1]} Road", bid, when))
            hh_ids.append((cur.lastrowid, bid, when))

    resident_ids = []    # (resident_id, barangay_id, registration date)
    for hid, hh_bid, hh_when in hh_ids:
        members = random.randint(2, 6)
        surname = random.choice(LAST)
        # Most households hold one family; some hold two, which is why RBI
        # Form C counts more families than households.
        families = 2 if random.random() < 0.14 else 1
        head_sex = random.choice(["M", "M", "F"])   # most heads male, not all
        for m in range(members):
            # m == 1 is the head's spouse, so the opposite sex; the rest are
            # children, roughly even. Without this the population comes out
            # badly skewed, which looks wrong on RBI Form C.
            if m == 0:
                sex = head_sex
            elif m == 1:
                sex = "F" if head_sex == "M" else "M"
            else:
                sex = random.choice(["M", "F"])
            first = random.choice(FIRST_M if sex == "M" else FIRST_F)
            is_head = 1 if m == 0 else 0
            if m <= 1:
                age = random.randint(28, 68)
                civil = random.choice(["Married", "Married", "Widowed", "Single"])
            else:
                age = random.randint(1, 26)
                civil = "Single"
            bd = today - timedelta(days=age * 365 + random.randint(0, 364))

            # --- RBI Form C fields -------------------------------------
            # Schooling: most school-age children attend, and the rest are
            # the out-of-school youth the form asks for.
            if 6 <= age <= 24:
                student = 1 if random.random() < 0.86 else 0
            else:
                student = 0

            # Labour force: 15 and over, not still in school full time.
            if age < 15 or student:
                employment = "not_in_labor_force"
            elif age >= 65:
                employment = ("employed" if random.random() < 0.22
                              else "not_in_labor_force")
            else:
                r = random.random()
                employment = ("employed" if r < 0.74
                              else "unemployed" if r < 0.83
                              else "not_in_labor_force")

            ofw = 1 if (22 <= age <= 60 and random.random() < 0.05) else 0
            solo = 1 if (age >= 22 and civil in ("Widowed", "Single")
                         and random.random() < 0.08) else 0
            citizenship = "Foreigner" if random.random() < 0.004 else "Filipino"
            family_no = str(random.randint(1, families))

            if employment == "unemployed":
                job = ""
            elif student:
                job = "Student"
            elif employment == "employed":
                job = random.choice(JOBS)
            else:
                job = ""

            cur = c.execute(
                """INSERT INTO resident (first_name, middle_name, last_name, birthdate, sex,
                   civil_status, occupation, contact, household_id, barangay_id, is_head,
                   is_indigent, is_student, is_pwd, is_4ps, is_ip,
                   employment_status, is_ofw, is_solo_parent, citizenship, family_no,
                   created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (first, random.choice(MIDDLE), surname, bd.isoformat(), sex, civil,
                 job,
                 f"09{random.randint(100000000, 999999999)}" if is_head else None,
                 hid, hh_bid, is_head,
                 1 if random.random() < 0.18 else 0,
                 student,
                 1 if random.random() < 0.07 else 0,
                 1 if random.random() < 0.15 else 0,
                 1 if random.random() < 0.09 else 0,
                 employment, ofw, solo, citizenship, family_no,
                 hh_when))
            resident_ids.append((cur.lastrowid, hh_bid, hh_when))

    # blotters
    cases = [
        ("Noise complaint during barangay fiesta", "Written apology and agreement on quiet hours"),
        ("Boundary dispute over a shared fence", "Relocation survey and restoration of the markers"),
        ("Unpaid debt from a sari-sari store", "Payment of the balance in three instalments"),
        ("Stray livestock damaging a vegetable plot", "Payment for the damaged crops and fencing"),
        ("Verbal altercation between neighbours", "Mutual apology and barangay mediation"),
        ("Minor traffic incident along the purok road", "Shouldering of repair costs"),
    ]
    for i in range(1, 41):
        narration, relief = cases[(i - 1) % len(cases)]
        (a, a_bid, _), (b, _, _) = random.sample(resident_ids, 2)
        name = lambda rid: " ".join(c.execute(
            "SELECT first_name, last_name FROM resident WHERE id=?", (rid,)).fetchone())
        c.execute(
            """INSERT INTO blotter (case_no, filed_on, complainant, respondent, narration,
               relief_sought, barangay_id, status) VALUES (?,?,?,?,?,?,?,?)""",
            (f"BLT-{today.year}-{i:03d}", a_day_in(min(today.month, random.randint(1, 12))).isoformat(),
             name(a), name(b), narration, relief, a_bid,
             "Resolved" if i % 3 == 0 else "Open"))

    # document requests
    # Only adults request documents: a barangay clearance or business permit
    # for a toddler would be nonsense on a printed certificate.
    adults = [r for r in resident_ids
              if (today - date.fromisoformat(
                  c.execute("SELECT birthdate FROM resident WHERE id=?",
                            (r[0],)).fetchone()[0])).days >= 18 * 365]
    for i in range(140):
        rid, r_bid, r_when = random.choice(adults)
        status = ["Pending", "Pending", "Processing", "Released", "Released"][i % 5]
        # requested some time after the resident was registered
        req = max(date.fromisoformat(r_when),
                  a_day_in(min(today.month, random.randint(1, 12))))
        c.execute(
            """INSERT INTO document_request (resident_id, barangay_id, doc_type, purpose,
               status, requested_on, released_on) VALUES (?,?,?,?,?,?,?)""",
            (rid, r_bid, random.choice(DOC_TYPES), random.choice(PURPOSES), status,
             req.isoformat(),
             (req + timedelta(days=2)).isoformat() if status == "Released" else None))

    c.commit()
    counts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
              for t in ("barangay", "household", "resident", "blotter", "document_request")}
    c.close()
    print("Created", DB)
    for k, v in counts.items():
        print(f"  {k:18} {v}")


if __name__ == "__main__":
    main()
