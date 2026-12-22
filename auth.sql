CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT UNIQUE,
  password TEXT NOT NULL,
  full_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'secretary' CHECK (role IN ('admin','secretary','resident')),
  barangay_id INTEGER REFERENCES barangay(id),
  resident_id INTEGER REFERENCES resident(id),
  status TEXT NOT NULL DEFAULT 'active'
      CHECK (status IN ('pending','active','rejected','suspended')),
  created_at TEXT NOT NULL,
  deleted_at TEXT
);

CREATE TABLE access_log (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id),
  action TEXT NOT NULL,
  target TEXT,
  target_id INTEGER,
  result TEXT NOT NULL,
  at TEXT NOT NULL
);
