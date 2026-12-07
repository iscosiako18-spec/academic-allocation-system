# Academic Allocation System

**Course:** Software Engineering Principles | **RFP:** Academic Allocation System
**Student:** Francis Rodriguez | **ID:** DHE26010079 (individual project)

A dashboard for a university department to assign sessional tutors to tutorial time slots.
Coordinators create slots and assign tutors. Tutors log in to see only their own slots.

## Scope (assignment constraints)

| Constraint | How I meet it |
|---|---|
| Max 3 core screens | Login, Dashboard, Slot Details (the small error page is not a feature screen) |
| Max 3 database entities | `users`, `slots`, `allocations` (see `schema.sql`) |
| Mandatory AI auditing | I reviewed every AI-generated block myself (see the audit log below) |

## Run it

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')" python app.py
# open http://127.0.0.1:5000
python -m unittest -v      # run the security and rule tests
```

Demo accounts (seeded on first run; change them with `ADMIN_PASSWORD` / `TUTOR_PASSWORD`
before first run, and never reuse these anywhere real):

| Username | Password | Role |
|---|---|---|
| `admin` | `ChangeMe!2026` | Coordinator |
| `asha`, `ben`, `chloe`, `dev` | `TutorPass!2026` | Tutor |

## System architecture

### Class diagram

```mermaid
classDiagram
    class User {
        +int id
        +string username
        +string full_name
        +string password_hash
        +string role  «admin | tutor»
    }
    class Slot {
        +int id
        +string course_code
        +string day
        +string start_time
        +string end_time
        +string room
        +int tutors_needed
    }
    class Allocation {
        +int id
        +int slot_id
        +int tutor_id
    }
    User "1" --> "0..*" Allocation : tutor is assigned
    Slot "1" --> "0..*" Allocation : is staffed by
```

### Sequence diagram: assigning a tutor

```mermaid
sequenceDiagram
    actor Admin as Coordinator
    participant B as Browser
    participant F as Flask app
    participant D as SQLite
    Admin->>B: Choose tutor, click "Assign tutor"
    B->>F: POST /slots/{id}/assign (session cookie + CSRF token)
    F->>F: Check CSRF token, then admin role
    F->>D: SELECT slot, tutor, current count (parameterised)
    F->>F: Is the slot full?
    F->>D: SELECT overlapping slots for this tutor (parameterised)
    alt Full, double-booked or invalid
        F-->>B: Redirect with error message
    else Valid
        F->>D: INSERT INTO allocations (?, ?)
        F-->>B: Redirect with success message
    end
```

## Security audit (Week 9 mandate): SQL injection and OWASP review

**What I was looking for.** AI assistants often build queries by pasting user input into
the SQL string, for example:

```python
# VULNERABLE (typical AI-generated pattern I rejected)
db.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'")
# Input  admin'--  turns this into a login with no password check.
```

**What I did.** I reviewed all 17 SQL call sites in `app.py` by hand (`grep -n "execute(" app.py`)
and confirmed each one uses `?` placeholders with a separate parameter tuple. No query is built with
f-strings, `%` formatting or `+` concatenation.

| Location in `app.py` | Query purpose | User input reaches it? | Result |
|---|---|---|---|
| `init_db` (seed) | Insert demo users and slots | No (constants) | Parameterised |
| `protect_and_load_user` | Load logged-in user | Session user id | Parameterised |
| `login` | Look up username | Yes (`username`) | Parameterised |
| `dashboard` (both queries) | Filter slots by course code | Yes (`q`) | Parameterised, `LIKE` wildcards escaped |
| `create_slot` | Insert slot | Yes (5 fields) | Parameterised and validated by allow-list or regex |
| `load_slot`, `slot_detail` | Fetch slot, tutors | URL id (`<int:>`) | Parameterised |
| `assign` | Tutor lookup, capacity, clash check, insert | Yes (`tutor_id`) | Parameterised, must be digits |
| `unassign`, `delete_slot` | Delete rows | Yes (ids) | Parameterised, must be digits |

**Other OWASP risks I checked.**

| Risk | Control in this project |
|---|---|
| Broken access control | `@login_required` / `@admin_required`; tutors can only open slots they are assigned to (403 otherwise) |
| Cryptographic failures | Passwords stored with Werkzeug salted hashes (never plain text) |
| Injection (SQL, XSS) | Parameterised SQL; Jinja auto-escaping; CSP with `script-src 'none'` |
| Identification and authentication failures | Session reset on login; generic login error (no username enumeration) |
| CSRF | Per-session token required on every POST |
| Security misconfiguration | `debug=False`, secret key from environment, secure headers, cookies `HttpOnly` and `SameSite=Lax` |

**Proof.** `tests/test_security.py` fires six SQL injection payloads (including `' OR '1'='1`,
`admin'--`, `'; DROP TABLE slots; --` and a `UNION SELECT`) at the login form and the course filter,
and checks that no login succeeds, no data leaks and no table is dropped. Run `python -m unittest -v`.

**Known limitations (honest list).** No login rate limiting or account lockout; no HTTPS in the
dev server (use a TLS reverse proxy in production); no password-change screen (scope limit);
SQLite is a single-file database.

### AI code audit log

| Date | Component | Tool | What AI produced | Reviewed by | Changes I made |
|---|---|---|---|---|---|
| 2026-12-06 | `app.py` (routes, validation, CSRF, headers), `schema.sql`, templates, CSS, `tests/test_security.py` | Claude (Anthropic) | First draft of the full prototype, tests and README | Francis Rodriguez | Checked all 17 queries use placeholders; tested admin'-- on login; ran the 11 tests |

## Social responsibility statement (Week 10 mandate)

I guarantee that this application does not exploit user data and does not violate the ACM Code of Ethics.

- **Data minimisation (ACM 1.6 privacy).** I store only a name, username, role and password hash.
  I collect no contact details, no tracking and no analytics, and I share nothing with third parties.
- **Least privilege and confidentiality.** Tutors see only the slots they are assigned to.
  Only coordinators can view all tutors and change allocations.
- **Fairness (ACM 1.4 non-discrimination).** The system applies only objective rules: capacity and
  no double-booking. It does not rank, score or filter tutors by any personal characteristic.
  Because the coordinator makes every assignment decision, a human stays accountable for who gets work.
- **Avoiding harm (ACM 1.2).** Allocation affects people's income, so I block silent
  double-bookings and show every change with a clear message.
- **Honesty about AI use (ACM 1.3).** I disclose AI assistance (see audit log) and take full responsibility
  for the final code.
- **Known gap.** A real deployment would need a retention policy and a privacy notice
  consistent with the university's policies.
  

## Project layout

```
app.py            routes, validation, security controls
schema.sql        the 3 entities
templates/        login, dashboard, slot details (+ error)
static/style.css  styling (no JavaScript)
tests/            security and allocation-rule tests
```
