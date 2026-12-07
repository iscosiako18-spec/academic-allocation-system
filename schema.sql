-- Entity 1: users (department admins and sessional tutors)
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    full_name     TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'tutor'))
);

-- Entity 2: slots (tutorial time slots that need tutors)
CREATE TABLE IF NOT EXISTS slots (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    course_code    TEXT NOT NULL,
    day            TEXT NOT NULL CHECK (day IN ('Mon','Tue','Wed','Thu','Fri')),
    start_time     TEXT NOT NULL,   -- 'HH:MM', 24h
    end_time       TEXT NOT NULL,
    room           TEXT NOT NULL,
    tutors_needed  INTEGER NOT NULL CHECK (tutors_needed BETWEEN 1 AND 10)
);

-- Entity 3: allocations (which tutor is assigned to which slot)
CREATE TABLE IF NOT EXISTS allocations (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_id   INTEGER NOT NULL REFERENCES slots(id) ON DELETE CASCADE,
    tutor_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE (slot_id, tutor_id)
);
