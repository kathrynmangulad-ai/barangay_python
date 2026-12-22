# Barangay Profiling — Python port

A working local version of the barangay records system, in Python.
Flask + SQLite, server-rendered pages. No database server to install.

Covers: resident and household profiling, blotter records, document requests
moving Pending -> Processing -> Released with a printable certificate and KP
Form 7, the resident portal, and the staff side of it - barangays and their
Punong Barangay, user accounts, resident-account approval, and the yearly
snapshot.

All 31 barangays of Sto. Niño, Cagayan are seeded, taken from the PHP system's
own `database/seed.sql`, with Centro Sur carrying the Punong Barangay that seed
records. An administrator sees all of them; a secretary only their own.

## Run it

You need Python 3 installed. Nothing else - no database server, it uses SQLite.
Run these from the folder this README is in (the repository root).

**macOS / Linux**

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python seed.py        # creates brgy.db with sample data
    .venv/bin/python seed_users.py  # creates the demo logins
    .venv/bin/python app.py

On a Mac you can instead double-click `Run Barangay Profiling.command`, which
does all of the above and opens your browser. Leave its Terminal window open
while you use the system.

**Windows** (PowerShell, including the VS Code terminal)

    python -m venv .venv
    .venv\Scripts\pip install -r requirements.txt
    .venv\Scripts\python seed.py
    .venv\Scripts\python seed_users.py
    .venv\Scripts\python app.py

Calling the commands by path, as above, avoids having to activate the virtual
environment - PowerShell's execution policy often blocks activation scripts.
If `python` opens the Microsoft Store instead of running, install Python from
python.org and tick "Add python.exe to PATH".

Then open http://127.0.0.1:5055

Stop the server with Control-C.

## Demo logins

    admin       / admin123       System Administrator   all barangays
    secretary   / secretary123   Barangay Secretary     CENTRO SUR
    resident    / resident123    Resident               CENTRO SUR

    secretary2  / secretary123   Barangay Secretary     ABARIONGAN RUAR
    resident2   / resident123    Resident (pending)     cannot sign in until approved
    resident3   / resident123    Resident (suspended)   cannot sign in

The last three are there so the Users and Resident accounts pages have
something to act on: sign in as `secretary` and approve `resident2`, and that
account can sign in straight away.

Resident logins are tied to a real seeded resident record, as the original
requires: a resident account with no linked record is refused.

Demo accounts for a local copy holding invented data. Do not reuse them.

## RBI Form C (DILG semestral monitoring report)

**Management -> RBI Form C** prints the Revised 2024 monitoring report a barangay
submits to the DILG C/MLGOO for encoding into BIS-BPS. Pick the semester and the
year; a secretary gets their own barangay, an administrator picks one. The form is
filed per barangay, so there is no municipal total.

Every figure is counted from the records as of the last day of the semester
(30 June or 31 December) - nothing is typed in by hand:

* population by the 17 age brackets, male / female / total
* total inhabitants, households and families
* labour force and unemployed, from each resident's employment status
* out-of-school children, 6-14 and 15-24: school age and not marked as a student
* PWDs, OFWs, solo parents and IPs
* civil status (single, married) and citizenship (Filipino, foreigner)
* prepared by the signed-in secretary, submitted by the barangay's Punong Barangay

If your DILG office defines out-of-school youth differently, that rule is the one
to change: it is `rbi_counts()` in `app.py`.

## What each role sees

| | admin | secretary | resident |
|---|---|---|---|
| Dashboard, residents, households | all barangays | own barangay | — |
| Blotter, documents, certificates | yes | own barangay | own records |
| Resident portal (`/my`) | — | — | yes |
| Resident accounts | any barangay | own barangay only | — |
| Barangays, Users | yes | — | — |
| Yearly snapshot | all + aggregate row | own barangay row | — |

A secretary who tries another barangay's resident account gets 403 and the
attempt is written to `access_log`.

## Signing in and registering

The signed-out pages are the PHP ones: the brand panel on the left listing what
the system covers, and the form card on the right with the show/hide password
button.

**Register** creates a resident account with status `pending` and a linked
resident record, exactly as `auth/register.php` does. It cannot sign in until a
secretary approves it on Resident Accounts. The sign-in page says which it is -
awaiting approval, not approved, or suspended - rather than a bare refusal.

**Forgot password** explains that there is no mail server in this copy, so a
one-time link is issued by staff from Users or Resident Accounts instead. In the
PHP system that link is emailed.

The sign-in card also carries a small collapsible note with the demo accounts.
That note is not in the PHP system; it is only there because this copy ships
with sample logins. Delete the `auth__demo` block in `templates/login.html` to
remove it.

## Themes

The palette button in the top bar opens the same eight themes as the PHP
system: Mist Blue, Slate Grey, Warm Paper, Soft Sage, Lavender, Midnight Blue,
Graphite and Barangay Teal. The colours were already in the copied stylesheet -
`:root` is Barangay Teal and each other theme is an `html[data-theme="<id>"]`
block - so this only adds the picker and the boot script.

The choice is kept in the browser, as `theme.php` keeps it: `bms.theme` for the
browser (what the sign-in page shows) and `bms.theme:<userId>` per account, so
people sharing a PC each get their own back. An inline script in `<head>`
applies it before the page paints, so it never flashes the default first. The
dashboard charts redraw themselves on a theme change.

## Resident photos

Staff can attach a photo to a resident on the Add/Edit Resident form — JPG, PNG
or GIF, up to 10MB, the same limits as the PHP system. Photos are written to
`uploads/residents/` beside the app, and the path is stored on the resident row.

Where there is no photo the system shows the resident's initials, with a small
male/female badge over the chip — exactly what the PHP does. The sample data
ships with no photos, because the residents in it are invented; the PHP system's
own `uploads/residents/` folder is empty too.

Photos are personal data, so they are **not** served as static files: the
`/uploads/residents/<file>` route requires a signed-in user, and a signed-out
request is sent to the login page.

## Password resets

There is no mail server in this local copy, so the Users and Resident accounts
pages show the one-time reset link on screen instead of emailing it - the same
fallback the PHP pages use when mail is not configured. The link works once and
expires after an hour.

## Sample data

Invented. Names, households, blotter cases and document requests are made up
for demonstration. No real resident data is included, and none should be added
to this copy.

Re-running `seed.py` deletes `brgy.db` and rebuilds it from scratch.

## Layout

    app.py         routes and queries
    auth.py        passwords, roles, access log
    schema.sql     tables
    auth.sql       users and access_log tables
    seed.py        sample data
    seed_users.py  demo logins
    templates/     pages
    static/        stylesheet (assets/ copied from the PHP system)
