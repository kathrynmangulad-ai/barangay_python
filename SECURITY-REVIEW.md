# Security and access-flow review — Barangay Profiling, Python port

Reviewed 13 December 2026 by Zero, at the owner's request.
**All 11 findings were fixed the same evening, on the owner's instruction, and
each fix was verified by re-running the attack that found it. The status column
below records that.** The findings are kept in full rather than deleted, so the
reasoning behind each control stays on the record.
Scope: `BrgyProfilingPython` as it stands today — every route, every guard,
the sign-in flow, and the barangay scoping. Compared against the PHP system
it was ported from.

**Every finding below was reproduced against a running copy, not read off the
code.** The database was rebuilt afterwards, so nothing in it was left changed.

This copy is a local demo holding invented data. None of this is urgent today.
All of it must be fixed before the system is put in front of a real barangay
with real residents in it.

---

## Summary

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | A secretary can read and change any other barangay's records | **High** | Fixed — `scoped_record()` |
| 2 | Any resident can read every document request and blotter in their barangay | **High** | Fixed — `require_staff` |
| 3 | No CSRF protection anywhere; the PHP has it on every form | **High** | Fixed — token + Origin check |
| 4 | No sign-in throttling; the PHP throttles | **Medium** | Fixed — 5 per 15 min |
| 5 | Fixed secret key in the source | **Medium** | Fixed — env or `.secret_key` |
| 6 | Failed sign-ins are not logged | **Medium** | Fixed — written to `access_log` |
| 7 | An administrator can demote themselves and lock everyone out | **Medium** | Fixed — self and last-admin refused |
| 8 | No minimum password length on admin-created accounts | **Medium** | Fixed — 8 everywhere |
| 9 | Anyone can create accounts and resident rows, unthrottled | **Medium** | Fixed — 3 per hour per address |
| 10 | Any signed-in user can fetch any resident's photo | **Low** | Fixed — own photo / own barangay |
| 11 | Sign-out is a GET | **Low** | Fixed — POST only |

Checked and found **sound**: SQL injection, path traversal, password storage,
the resident-portal scoping, and the resident-account approval rules.

---

## 1. A secretary can read and change any other barangay's records — High

The barangay scoping filters **lists**. It does not guard **single records**.
`brgy_where()` is applied to `/residents`, `/documents`, `/blotters` and the
dashboard, so a secretary's lists look correctly limited to her own barangay.
But every route that takes a record id — `/residents/<id>/edit`,
`/residents/<id>/archive`, `/documents/<id>/advance`, `/documents/<id>/print`,
`/blotters/<id>/resolve`, `/blotters/<id>/kp7` — loads that id with no barangay
check at all. Guessing or incrementing an id is enough.

Signed in as the **Centro Sur** secretary, against **Virginia's** records:

    open the edit form for a Virginia resident ....... 200 OK
    print a Virginia certificate .................... 200 OK
    open a Virginia KP Form 7 ....................... 200 OK
    resolve a Virginia blotter ...................... Open -> Resolved
    archive a Virginia resident ..................... archived 0 -> 1

So a secretary of one barangay can close another barangay's blotter case,
archive its residents, and print its certificates on its own letterhead.

The PHP guards this. `secretary/resident_accounts.php` checks
`(int)$target['barangay_id'] !== (int)$viewBrgy` before acting and calls
`deny_access()` with a logged denial. That check was never carried across to
the record routes.

**Fix.** Load every record through one helper that applies the viewer's
barangay, and `abort(403)` plus `log_access(..., 'denied')` when it does not
match — the same shape `resident_accounts` already uses. This is the single
most important item on the list.

## 2. Any resident can read every document request and blotter in their barangay — High

`/documents` and `/blotters` are guarded with `require_login`, not
`require_staff`. The navigation hides them from residents, but the routes
answer anyway.

Signed in as a plain resident:

    GET /documents .... 200, 16 rows, other residents' full names and
                        what each of them asked the barangay for
    GET /blotters ..... 200, every blotter in the barangay

A resident can see that a neighbour requested a Certificate of Indigency, and
can read blotter entries naming other people. That is other people's personal
data, and in the blotter case data about disputes between named individuals.

This is the clearest conflict with the data privacy policy, which commits to
need-to-know access. Under RA 10173 this is the kind of disclosure that has to
be prevented, not merely discouraged by hiding a menu item.

**Fix.** Change both routes to `require_staff`. Residents already have
`/my`, `/my/documents/request` and `/my/blotter/request`, which correctly show
only their own records — that is where their access belongs.

## 3. No CSRF protection anywhere — High

The PHP calls `require_csrf()` or `csrf_verify_get()` in **16 files**. The
Python port has **none**: no token is issued, none is checked.

Signed in as an administrator, a request carrying an off-site `Origin`:

    POST /users?tab=secretary   (Origin: https://evil.example)
    action=suspend&id=<secretary2>
    -> secretary2: active -> suspended

Any page a signed-in staff member visits can silently suspend accounts, delete
users, approve registrations, archive residents, advance documents, or issue a
password-reset link, with no interaction beyond loading that page.

**Fix.** Issue a per-session token, put it in every form, and check it on
every POST — plus an `Origin`/`Referer` check as a second line. Flask-WTF's
`CSRFProtect` does the whole thing in a few lines.

## 4. No sign-in throttling — Medium

The PHP has `login_is_throttled()` and `login_record_failure()`. The port has
neither. Twenty wrong passwords in a row were all accepted with no delay, no
lockout and no record, and the correct password worked immediately afterwards.

**Fix.** Port the PHP's throttle: count failures per username and per IP, and
refuse for a few minutes past a threshold.

## 5. Fixed secret key in the source — Medium

    app.secret_key = "barangay-profiling-local-demo"

The key that signs session cookies is a constant committed to the repository.
Anyone who reads the source can forge a session cookie for any account,
including an administrator. Harmless while this is one person's local copy;
fatal the moment it is reachable over a network.

**Fix.** Read it from an environment variable, generate a random one on first
run and store it outside the repository, and refuse to start with the demo
value when not on localhost. Rotating the key signs everyone out, which is the
correct behaviour.

## 6. Failed sign-ins are not logged — Medium

`access_log` records successful sign-ins, role denials and record changes, but
a wrong password writes nothing. After twenty failed attempts the log was
empty. An attack leaves no trace, and nobody can answer "was this account
attacked?" afterwards.

**Fix.** Log every failed attempt with the username tried and the IP, as the
PHP does. Never log the password attempted.

## 7. An administrator can demote themselves — Medium

`/users/<id>/edit` lets an administrator set their own role to `resident`.
Confirmed: account 1 went `admin -> resident` in one request. With one
administrator — which is how this ships — that locks everyone out of Users and
Barangays permanently, with no way back through the interface.

Deleting your own account **is** already blocked. Demoting it is not.

**Fix.** Refuse a role change on your own account, and refuse to remove the
last administrator.

## 8. No minimum password length on admin-created accounts — Medium

Self-registration enforces 8 characters and so does the reset form. The admin
Create User form does not: an account was created with the password `1`.

**Fix.** Apply the same minimum everywhere a password is set.

## 9. Anyone can create accounts and resident rows, unthrottled — Medium

`/register` is unauthenticated by design, as in the PHP. But it writes a
**resident record** as well as a user, with attacker-chosen names, in any
barangay they pick. Five anonymous registrations in a row went straight
through: 514 resident rows became 519. There is no captcha, no rate limit and
no email confirmation.

The accounts cannot sign in until approved, so this is pollution rather than
access — but it fills the resident table, which is the barangay's actual
records, and it gives the secretary a queue of fakes to wade through.

**Fix.** Rate-limit registration per IP, and do not write the resident row
until a secretary approves the account — link it at approval time instead.

## 10. Any signed-in user can fetch any resident's photo — Low

`/uploads/residents/<file>` requires a sign-in, which is right and better than
serving them as static files. But it does not check **which** signed-in user:
any resident could fetch another resident's photo if they learned the filename.
Filenames are 16 random hex characters, so guessing is not practical — this is
defence in depth, not an open door.

Path traversal was tested and is properly refused.

**Fix.** Check that the requester is staff, or that the photo is their own.

## 11. Sign-out is a GET — Low

`/logout` responds to GET, so any page can sign a user out with an image tag.
A nuisance, not a breach.

**Fix.** Make it a POST.

---

## Checked and sound

- **SQL injection.** Every query uses bound parameters. `' OR '1'='1`,
  `'; DROP TABLE resident;--` and a `UNION SELECT` were all passed through the
  search and filter inputs: all returned 200 with no effect, and the table was
  intact afterwards. Table and column names are never taken from user input.
- **Path traversal.** `../`, URL-encoded `..%2f` and `....//` against the photo
  route were all refused by `send_from_directory`.
- **Password storage.** PBKDF2-HMAC-SHA256, 200,000 iterations, 16-byte random
  salt per password, compared with `secrets.compare_digest`. Sound.
- **Reset tokens.** Stored as a SHA-256 hash, single use, one-hour expiry, and
  issuing a new one voids the old. Sound.
- **Resident portal.** `/my`, `/my/profile` and the two request forms all key
  off the session's own `resident_id`. A resident cannot reach another
  resident's record through them.
- **Resident-account approval.** `resident_accounts` does check role and
  barangay before acting, and logs denials. It is the model the record routes
  should follow (finding 1).
- **Barangay widening.** A secretary passing `?barangay_id=` is ignored;
  `scope_bid()` only honours it for an administrator.
- **Role guards.** All 30 routes carry an explicit guard. A resident gets 403
  on every staff page, and a resident account with no linked record is refused
  outright, as the PHP requires.

---

## What was done, and how it was checked

Each fix was verified by re-running the exact request that exposed the problem.
Before and after, same request:

| Attack | Before | After |
|---|---|---|
| Centro Sur secretary opens a Virginia resident's edit form | 200 | **403** |
| …prints a Virginia certificate | 200 | **403** |
| …opens a Virginia KP Form 7 | 200 | **403** |
| …archives a Virginia resident | archived 0 → 1 | **403**, unchanged |
| …resolves a Virginia blotter | Open → Resolved | **403**, unchanged |
| …advances a Virginia document | status moved | **403**, unchanged |
| Resident opens `/documents` | 200, 16 rows of other people | **403** |
| Resident opens `/blotters` | 200, every entry | **403** |
| Forged POST from `evil.example` suspends an account | account suspended | **403** |
| Forged POST with a valid token but foreign Origin | — | **403** |
| Right Origin, wrong token | — | **403** |
| 7 wrong passwords in a row | all accepted | **throttled at 5** |
| Correct password while throttled | signed in | **refused** |
| Failed sign-ins in `access_log` | 0 | **logged, with username and IP** |
| Admin demotes own account | admin → resident | **refused**, still admin |
| Admin creates an account with password `1` | accepted | **refused** |
| 5 anonymous registrations | all 5 created | **3 created, 2 refused** |
| Another barangay's secretary fetches a resident photo | 200 | **403** |
| A different resident fetches that photo | 200 | **403** |
| `GET /logout` | signed out | **405** |

And the work still works — re-checked after every change:

- The Centro Sur secretary can still open, print and act on **her own**
  barangay's residents, documents and blotters, and all her pages return 200.
- An administrator still reaches every barangay.
- A resident can still use `/my`, see their own profile, and file a document
  request end to end.
- All 24 pages across the four roles return what they should.
- The seeded database was rebuilt afterwards, so nothing the testing touched
  was left behind.

### Notes on the fixes

- **`scoped_record()`** is the single helper every record route now loads
  through. It 404s an unknown id, and 403s a record outside the viewer's
  barangay while writing `cross_barangay_denied:<table>` to the access log.
  An administrator is not pinned to a barangay, so they are unaffected.
- **CSRF** is hand-rolled rather than Flask-WTF, deliberately: no new package
  to install on the owner's Mac. A per-session token sits in all 19 forms and
  is checked before the view runs, with an Origin/Referer check as a second
  line, so a forged POST fails even if a token leaked. The token survives
  sign-in so the login form itself is protected.
- **Throttling** is in process memory, which is right for one local process but
  resets on restart and would not hold across several workers. If this is ever
  deployed behind more than one worker, move the counter to the database.
- **Cookies** are now `HttpOnly` and `SameSite=Lax`. `Secure` is off for the
  local `http://` copy and turns on with `BRGY_HTTPS=1`.
- **Registration** still writes a resident row, as `auth/register.php` does —
  that parity was kept on purpose. Only the rate limit is new.

## Still open, and not a code fix

The data privacy policy at `Company/DATA-PRIVACY-POLICY.md` is still marked
**not reviewed by counsel**, and sections 2, 7, 9 and 10 create real
obligations. Findings 1, 2 and 10 were exactly the access controls that policy
promises, and they are now in place — but the review itself is still owed, and
only the owner can book it.

## What this review did not cover

Worth being plain about the edges, so nobody reads more assurance into this
than it earned:

- **No HTTPS.** The app serves plain `http://` on localhost. Over a network,
  everything including passwords would travel in the clear. Deployment, TLS,
  reverse proxy and server hardening are all out of scope here.
- **No dependency audit.** Flask and its dependencies were not checked for
  known vulnerabilities.
- **Not a penetration test.** This was a read of the code plus targeted tests
  of the access rules. It is not a substitute for an independent review before
  the system holds real residents' data.
- **The .NET API and the Vite frontend** in this product were not looked at;
  this review is the Python port only.
