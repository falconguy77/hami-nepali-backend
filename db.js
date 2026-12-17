const path = require('path');
const Database = require('better-sqlite3');

const db = new Database(path.join(__dirname, 'data', 'app.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    city TEXT NOT NULL DEFAULT 'Berlin',
    role TEXT NOT NULL DEFAULT 'member',
    tier INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_id INTEGER,
    type TEXT NOT NULL CHECK(type IN ('news', 'event')),
    city TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    venue TEXT,
    event_date TEXT,
    capacity INTEGER DEFAULT 200,
    status TEXT NOT NULL DEFAULT 'approved',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS ticket_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    post_id INTEGER NOT NULL,
    qty INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'confirmed',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    post_id INTEGER NOT NULL,
    ticket_code TEXT UNIQUE NOT NULL,
    attendee_name TEXT NOT NULL,
    checked_in_at TEXT,
    FOREIGN KEY (order_id) REFERENCES ticket_orders(id) ON DELETE CASCADE,
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_posts_filter ON posts(status, city, type);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS idx_orders_user ON ticket_orders(user_id);
`);

if (db.prepare('SELECT COUNT(*) AS c FROM posts').get().c === 0) {
  const ins = db.prepare(`INSERT INTO posts (type, city, title, summary, venue, event_date, status) VALUES (?, ?, ?, ?, ?, ?, 'approved')`);
  ins.run('news', 'Deutschland', 'Wichtige Fristen für Studierende & Arbeitnehmer in Deutschland', 'Übersicht zu Krankenkasse, Steuer-ID und Anmeldung nach einem Umzug.', null, null);
  ins.run('event', 'Berlin', 'Nepali Community Meetup & Momo Evening', 'Austausch für Neuankömmlinge, Studierende und Berufstätige in Berlin.', 'Berlin-Friedrichshain', '2026-12-27 18:00');
  ins.run('event', 'Frankfurt', 'Rhein-Main Cultural & Networking Night', 'Gemeinsamer Abend für die Community aus Frankfurt, Offenbach und Mainz.', 'Frankfurt Innenstadt', '2027-01-10 17:30');
}

process.on('exit', () => db.close());

// --- Hami Nepali Phase 2 Schema Migrations ---
function safeAlter(sql) {
  try { db.exec(sql); } catch (e) {}
}
safeAlter("ALTER TABLE users ADD COLUMN avatar_url TEXT");
safeAlter("ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''");
safeAlter("ALTER TABLE users ADD COLUMN activity_points INTEGER NOT NULL DEFAULT 0");
safeAlter("ALTER TABLE posts ADD COLUMN cover_image TEXT");

db.exec(`
  CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS post_interests (
    post_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (post_id, user_id)
  );
  CREATE TABLE IF NOT EXISTS support_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    sender_role TEXT NOT NULL CHECK(sender_role IN ('user', 'admin')),
    sender_id INTEGER NOT NULL,
    message TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
`);

module.exports = db;
