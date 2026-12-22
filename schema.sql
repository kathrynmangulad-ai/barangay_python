PRAGMA foreign_keys = ON;

CREATE TABLE barangay (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  municipality TEXT NOT NULL,
  province TEXT NOT NULL,
  captain TEXT                       -- Punong Barangay, certificate signatory
);

CREATE TABLE household (
  id INTEGER PRIMARY KEY,
  number TEXT NOT NULL UNIQUE,
  purok TEXT NOT NULL,
  address TEXT NOT NULL,
  barangay_id INTEGER NOT NULL REFERENCES barangay(id),
  created_at TEXT NOT NULL DEFAULT '',
  deleted_at TEXT
);

CREATE TABLE resident (
  id INTEGER PRIMARY KEY,
  first_name TEXT NOT NULL,
  middle_name TEXT,
  last_name TEXT NOT NULL,
  suffix TEXT,
  birthdate TEXT NOT NULL,
  sex TEXT NOT NULL CHECK (sex IN ('M','F')),
  civil_status TEXT NOT NULL,
  occupation TEXT,
  contact TEXT,
  photo TEXT,
  household_id INTEGER REFERENCES household(id),
  barangay_id INTEGER NOT NULL REFERENCES barangay(id),
  is_head INTEGER NOT NULL DEFAULT 0,
  is_indigent INTEGER NOT NULL DEFAULT 0,
  is_student INTEGER NOT NULL DEFAULT 0,
  is_pwd INTEGER NOT NULL DEFAULT 0,
  is_4ps INTEGER NOT NULL DEFAULT 0,
  is_ip INTEGER NOT NULL DEFAULT 0,
  -- RBI Form C (DILG semestral monitoring report) fields
  employment_status TEXT NOT NULL DEFAULT '',   -- employed | unemployed | not_in_labor_force | ''
  is_ofw INTEGER NOT NULL DEFAULT 0,
  is_solo_parent INTEGER NOT NULL DEFAULT 0,
  citizenship TEXT NOT NULL DEFAULT 'Filipino', -- Filipino | Foreigner
  family_no TEXT NOT NULL DEFAULT '',           -- groups residents into families inside one household
  created_at TEXT NOT NULL DEFAULT '',
  archived INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE blotter (
  id INTEGER PRIMARY KEY,
  case_no TEXT NOT NULL UNIQUE,
  filed_on TEXT NOT NULL,
  complainant TEXT NOT NULL,
  respondent TEXT NOT NULL,
  narration TEXT NOT NULL,
  relief_sought TEXT NOT NULL,
  barangay_id INTEGER NOT NULL REFERENCES barangay(id),
  status TEXT NOT NULL DEFAULT 'Open'
);

CREATE TABLE document_request (
  id INTEGER PRIMARY KEY,
  resident_id INTEGER NOT NULL REFERENCES resident(id),
  barangay_id INTEGER NOT NULL REFERENCES barangay(id),
  doc_type TEXT NOT NULL,
  purpose TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Pending',
  requested_on TEXT NOT NULL,
  released_on TEXT,
  control_no TEXT
);

-- Yearly snapshot, written by the Yearly capture page.
-- barangay_id = 0 is the all-barangays aggregate row (admin only).
CREATE TABLE barangay_yearly_stats (
  stat_year INTEGER NOT NULL,
  barangay_id INTEGER NOT NULL,
  residents INTEGER NOT NULL DEFAULT 0,
  households INTEGER NOT NULL DEFAULT 0,
  students INTEGER NOT NULL DEFAULT 0,
  pwd INTEGER NOT NULL DEFAULT 0,
  seniors INTEGER NOT NULL DEFAULT 0,
  male INTEGER NOT NULL DEFAULT 0,
  female INTEGER NOT NULL DEFAULT 0,
  documents INTEGER NOT NULL DEFAULT 0,
  blotters INTEGER NOT NULL DEFAULT 0,
  captured_at TEXT NOT NULL,
  captured_by INTEGER,
  PRIMARY KEY (stat_year, barangay_id)
);

-- One-time password reset tokens, as issued by the Users page.
CREATE TABLE password_reset (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  token TEXT NOT NULL,
  issued_by INTEGER,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);
