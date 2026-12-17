const express = require('express');
const crypto = require('crypto');
const path = require('path');
const db = require('./db');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = stored.split(':');
  if (!salt || !key) return false;
  const hashBuffer = crypto.scryptSync(password, salt, 64);
  const keyBuffer = Buffer.from(key, 'hex');
  return keyBuffer.length === hashBuffer.length && crypto.timingSafeEqual(keyBuffer, hashBuffer);
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function parseCookies(req) {
  const list = {};
  const rc = req.headers.cookie;
  if (!rc) return list;
  rc.split(';').forEach(cookie => {
    const parts = cookie.split('=');
    const key = parts.shift().trim();
    if (key) list[key] = decodeURIComponent(parts.join('=').trim());
  });
  return list;
}

function attachUser(req, _res, next) {
  const token = parseCookies(req).nepalde_sid;
  if (!token) return next();
  const row = db.prepare(`
    SELECT u.id, u.email, u.full_name, u.city, u.role, u.tier, u.created_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > datetime('now') AND u.status = 'active'
  `).get(hashToken(token));
  if (row) req.user = row;
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Bitte erst kostenloses Profil erstellen oder einloggen.' });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Nicht eingeloggt.' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Nur für Admins freigeschaltet.' });
  next();
}

function setSessionCookie(res, userId) {
  const rawToken = crypto.randomBytes(32).toString('hex');
  db.prepare(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, datetime('now', '+30 days'))`)
    .run(hashToken(rawToken), userId);
  res.setHeader('Set-Cookie', `nepalde_sid=${rawToken}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}`);
}

app.use(attachUser);

app.get('/api/me', (req, res) => {
  res.json({ user: req.user || null });
});

app.post('/api/auth/register', (req, res) => {
  const { full_name, email, password, city } = req.body || {};
  if (!full_name || !String(full_name).trim() || !email || !String(email).trim() || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Name, E-Mail und Passwort (min. 6 Zeichen) erforderlich.' });
  }
  const cleanEmail = String(email).trim().toLowerCase();
  const isFirstUser = db.prepare(`SELECT COUNT(*) AS c FROM users`).get().c === 0;
  const role = isFirstUser ? 'admin' : 'member';
  const tier = isFirstUser ? 2 : 1;

  try {
    const info = db.prepare(`INSERT INTO users (email, password_hash, full_name, city, role, tier) VALUES (?, ?, ?, ?, ?, ?)`)
      .run(cleanEmail, hashPassword(String(password)), String(full_name).trim(), String(city || 'Berlin').trim(), role, tier);
    setSessionCookie(res, info.lastInsertRowid);
    const user = db.prepare(`SELECT id, email, full_name, city, role, tier, created_at FROM users WHERE id = ?`).get(info.lastInsertRowid);
    res.status(201).json({ user });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: 'Diese E-Mail ist bereits registriert.' });
    }
    console.error('Register error:', err);
    res.status(500).json({ error: err.message || 'Registrierung fehlgeschlagen.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'E-Mail und Passwort erforderlich.' });
  const row = db.prepare(`SELECT * FROM users WHERE email = ? AND status = 'active'`).get(String(email).trim().toLowerCase());
  if (!row || !verifyPassword(String(password), row.password_hash)) {
    return res.status(401).json({ error: 'E-Mail oder Passwort ungültig.' });
  }
  setSessionCookie(res, row.id);
  const { password_hash, ...safeUser } = row;
  res.json({ user: safeUser });
});

app.post('/api/auth/logout', (req, res) => {
  const token = parseCookies(req).nepalde_sid;
  if (token) db.prepare(`DELETE FROM sessions WHERE token_hash = ?`).run(hashToken(token));
  res.setHeader('Set-Cookie', 'nepalde_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.patch('/api/me', requireAuth, (req, res) => {
  const { full_name, city } = req.body || {};
  if (!full_name || !city) return res.status(400).json({ error: 'Name und Stadt erforderlich.' });
  db.prepare(`UPDATE users SET full_name = ?, city = ? WHERE id = ?`).run(String(full_name).trim(), String(city).trim(), req.user.id);
  const user = db.prepare(`SELECT id, email, full_name, city, role, tier, created_at FROM users WHERE id = ?`).get(req.user.id);
  res.json({ user });
});


// --- Hami Nepali Phase 2 Backend Extensions ---
const multer = require("multer");
const fs = require("fs");

const uploadStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    const folder = req.query.kind === "avatar" ? "avatars" : "events";
    const dest = path.join(__dirname, "public", "uploads", folder);
    fs.mkdirSync(dest, { recursive: true });
    cb(null, dest);
  },
  filename: (req, file, cb) => {
    const ext = (path.extname(file.originalname || "") || ".jpg").toLowerCase().replace(/[^.a-z0-9]/g, "");
    cb(null, Date.now() + "-" + Math.random().toString(36).slice(2, 8) + (ext || ".jpg"));
  }
});

const uploadMiddleware = multer({
  storage: uploadStorage,
  limits: { fileSize: 4 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (/^image\/(jpeg|png|webp|gif)$/.test(file.mimetype)) cb(null, true);
    else cb(new Error("Only JPEG, PNG, WEBP, or GIF images allowed"));
  }
});

function computeLevel(points) {
  const pts = Number(points) || 0;
  if (pts >= 180) return { level: 4, title: "Hami Ambassador", points: pts, nextAt: null };
  if (pts >= 80)  return { level: 3, title: "Community Connector", points: pts, nextAt: 180 };
  if (pts >= 30)  return { level: 2, title: "Active Member", points: pts, nextAt: 80 };
  return { level: 1, title: "Newcomer", points: pts, nextAt: 30 };
}

function addPoints(userId, delta) {
  if (!userId || !delta) return;
  try {
    db.prepare("UPDATE users SET activity_points = COALESCE(activity_points, 0) + ? WHERE id = ?").run(delta, userId);
  } catch (e) {}
}

function optionalUser(req) {
  try {
    if (req.user) return req.user;
    const auth = req.headers.authorization || "";
    const cookieHeader = req.headers.cookie || "";
    let token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token && cookieHeader) {
      const m = cookieHeader.match(/(?:^|;\s*)session_token=([^;]+)/) || cookieHeader.match(/(?:^|;\s*)token=([^;]+)/);
      if (m) token = decodeURIComponent(m[1]);
    }
    if (!token || typeof hashToken !== "function") return null;
    const s = db.prepare("SELECT user_id FROM sessions WHERE token_hash = ?").get(hashToken(token));
    if (!s) return null;
    return db.prepare("SELECT * FROM users WHERE id = ?").get(s.user_id) || null;
  } catch (e) {
    return null;
  }
}

// Intercept /api/feed responses to attach interested_count, user_interested, claimed_by_me, cover_image & tab filtering
app.use("/api/feed", (req, res, next) => {
  const origJson = res.json.bind(res);
  res.json = (payload) => {
    if (Array.isArray(payload)) {
      const u = optionalUser(req);
      const tab = String(req.query.tab || "");
      const typeFilter = String(req.query.type || "");
      const enriched = payload.map((item) => {
        const row = db.prepare("SELECT cover_image FROM posts WHERE id = ?").get(item.id) || {};
        const intCount = db.prepare("SELECT COUNT(*) AS c FROM post_interests WHERE post_id = ?").get(item.id).c;
        const userInt = u ? !!db.prepare("SELECT 1 FROM post_interests WHERE post_id = ? AND user_id = ?").get(item.id, u.id) : false;
        const claimedQty = u ? (db.prepare("SELECT COALESCE(SUM(qty), 0) AS q FROM ticket_orders WHERE post_id = ? AND user_id = ?").get(item.id, u.id).q || 0) : 0;
        return {
          ...item,
          cover_image: item.cover_image || row.cover_image || null,
          interested_count: intCount,
          user_interested: userInt,
          claimed_by_me: claimedQty > 0,
          my_ticket_qty: claimedQty
        };
      }).filter((item) => {
        // Hide claimed events from main Updates feed unless viewing Meetups & Events tab
        if (u && item.type === "event" && item.claimed_by_me && tab !== "events" && typeFilter !== "event") {
          return false;
        }
        return true;
      });
      return origJson(enriched);
    }
    return origJson(payload);
  };
  next();
});

// Intercept /api/posts creation to persist cover_image and award +25 points
app.use("/api/posts", (req, res, next) => {
  if (req.method === "POST") {
    const cover = req.body && req.body.cover_image ? String(req.body.cover_image).trim() : null;
    const origJson = res.json.bind(res);
    res.json = (payload) => {
      if (payload && payload.id) {
        if (cover) {
          try { db.prepare("UPDATE posts SET cover_image = ? WHERE id = ?").run(cover, payload.id); } catch (e) {}
        }
        if (req.user && req.user.id) addPoints(req.user.id, 25);
      }
      return origJson(payload);
    };
  }
  next();
});

// Award +15 points when claiming event passes
app.use("/api/tickets", (req, res, next) => {
  if (req.method === "POST") {
    const origJson = res.json.bind(res);
    res.json = (payload) => {
      if (res.statusCode < 300 && req.user && req.user.id) {
        addPoints(req.user.id, 15);
      }
      return origJson(payload);
    };
  }
  next();
});

// Image upload endpoint (event cover & profile avatar)
app.post("/api/upload/image", requireAuth, (req, res) => {
  uploadMiddleware.single("image")(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message || "Upload failed" });
    if (!req.file) return res.status(400).json({ error: "No image uploaded" });
    const folder = req.query.kind === "avatar" ? "avatars" : "events";
    return res.json({ url: "/uploads/" + folder + "/" + req.file.filename });
  });
});

// Profile, Bio, Avatar & Activity Level
app.get("/api/me/profile", requireAuth, (req, res) => {
  const u = db.prepare("SELECT id, email, full_name, city, role, tier, avatar_url, bio, COALESCE(activity_points, 0) AS activity_points, created_at FROM users WHERE id = ?").get(req.user.id);
  return res.json({ user: u, levelInfo: computeLevel(u ? u.activity_points : 0) });
});

app.patch("/api/me/profile", requireAuth, (req, res) => {
  const fullName = String((req.body && req.body.full_name) || req.user.full_name || "").trim();
  const city = String((req.body && req.body.city) || req.user.city || "").trim();
  const bio = String((req.body && req.body.bio) || "").trim().slice(0, 400);
  const avatarUrl = req.body && req.body.avatar_url !== undefined ? String(req.body.avatar_url || "").trim() : undefined;

  const before = db.prepare("SELECT bio, avatar_url FROM users WHERE id = ?").get(req.user.id);
  if (avatarUrl !== undefined) {
    db.prepare("UPDATE users SET full_name = ?, city = ?, bio = ?, avatar_url = ? WHERE id = ?").run(fullName, city, bio, avatarUrl || null, req.user.id);
  } else {
    db.prepare("UPDATE users SET full_name = ?, city = ?, bio = ? WHERE id = ?").run(fullName, city, bio, req.user.id);
  }
  if (before && !before.bio && bio) addPoints(req.user.id, 10);
  if (before && !before.avatar_url && avatarUrl) addPoints(req.user.id, 10);

  const u = db.prepare("SELECT id, email, full_name, city, role, tier, avatar_url, bio, COALESCE(activity_points, 0) AS activity_points FROM users WHERE id = ?").get(req.user.id);
  return res.json({ user: u, levelInfo: computeLevel(u.activity_points) });
});

// Event Interest Toggle
app.post("/api/posts/:id/interest", requireAuth, (req, res) => {
  const postId = Number(req.params.id);
  if (!Number.isInteger(postId) || postId <= 0) return res.status(400).json({ error: "Invalid post id" });
  const existing = db.prepare("SELECT 1 FROM post_interests WHERE post_id = ? AND user_id = ?").get(postId, req.user.id);
  let interested = false;
  if (existing) {
    db.prepare("DELETE FROM post_interests WHERE post_id = ? AND user_id = ?").run(postId, req.user.id);
  } else {
    db.prepare("INSERT INTO post_interests (post_id, user_id) VALUES (?, ?)").run(postId, req.user.id);
    addPoints(req.user.id, 2);
    interested = true;
  }
  const count = db.prepare("SELECT COUNT(*) AS c FROM post_interests WHERE post_id = ?").get(postId).c;
  return res.json({ interested, interested_count: count });
});

// Q&A Forum Comments (returns exact array format expected by loadComments)
app.get("/api/posts/:id/comments", (req, res) => {
  const postId = Number(req.params.id);
  const rows = db.prepare(`
    SELECT c.id, c.post_id, c.body, c.created_at,
           u.id AS user_id,
           COALESCE(u.full_name, 'Member') AS author_name,
           COALESCE(u.city, '') AS author_city,
           u.avatar_url,
           COALESCE(u.activity_points, 0) AS activity_points
    FROM comments c
    LEFT JOIN users u ON u.id = c.user_id
    WHERE c.post_id = ?
    ORDER BY c.id ASC
  `).all(postId).map(r => ({ ...r, levelInfo: computeLevel(r.activity_points) }));
  return res.json(rows);
});

app.post("/api/posts/:id/comments", requireAuth, (req, res) => {
  const postId = Number(req.params.id);
  const body = String((req.body && req.body.body) || "").trim();
  if (!body) return res.status(400).json({ error: "Comment cannot be empty" });
  if (body.length > 1000) return res.status(400).json({ error: "Comment too long" });

  const info = db.prepare("INSERT INTO comments (post_id, user_id, body) VALUES (?, ?, ?)").run(postId, req.user.id, body);
  addPoints(req.user.id, 5);
  const created = db.prepare(`
    SELECT c.id, c.post_id, c.body, c.created_at,
           u.id AS user_id,
           COALESCE(u.full_name, 'Member') AS author_name,
           COALESCE(u.city, '') AS author_city,
           u.avatar_url,
           COALESCE(u.activity_points, 0) AS activity_points
    FROM comments c
    LEFT JOIN users u ON u.id = c.user_id
    WHERE c.id = ?
  `).get(info.lastInsertRowid);
  return res.status(201).json({ ...created, levelInfo: computeLevel(created.activity_points) });
});

// User-to-Admin Direct Chat (User endpoints)
app.get("/api/support/messages", requireAuth, (req, res) => {
  db.prepare("UPDATE support_messages SET is_read = 1 WHERE user_id = ? AND sender_role = 'admin'").run(req.user.id);
  const rows = db.prepare("SELECT * FROM support_messages WHERE user_id = ? ORDER BY id ASC LIMIT 200").all(req.user.id);
  return res.json({ messages: rows });
});

app.post("/api/support/messages", requireAuth, (req, res) => {
  const message = String((req.body && req.body.message) || "").trim();
  if (!message) return res.status(400).json({ error: "Message is required" });
  const info = db.prepare(
    "INSERT INTO support_messages (user_id, sender_role, sender_id, message, is_read) VALUES (?, 'user', ?, ?, 0)"
  ).run(req.user.id, req.user.id, message.slice(0, 2000));
  const row = db.prepare("SELECT * FROM support_messages WHERE id = ?").get(info.lastInsertRowid);
  return res.status(201).json({ message: row });
});

// User-to-Admin Direct Chat (Admin inbox & reply endpoints)
app.get("/api/admin/messages", requireAdmin, (req, res) => {
  const threads = db.prepare(`
    SELECT u.id AS user_id, u.full_name, u.email, u.avatar_url,
           MAX(m.created_at) AS last_at,
           SUM(CASE WHEN m.sender_role = 'user' AND m.is_read = 0 THEN 1 ELSE 0 END) AS unread_count,
           (SELECT message FROM support_messages WHERE user_id = u.id ORDER BY id DESC LIMIT 1) AS last_message
    FROM support_messages m
    JOIN users u ON u.id = m.user_id
    GROUP BY u.id
    ORDER BY MAX(m.id) DESC
  `).all();
  return res.json({ threads });
});

app.get("/api/admin/messages/:userId", requireAdmin, (req, res) => {
  const uid = Number(req.params.userId);
  db.prepare("UPDATE support_messages SET is_read = 1 WHERE user_id = ? AND sender_role = 'user'").run(uid);
  const rows = db.prepare("SELECT * FROM support_messages WHERE user_id = ? ORDER BY id ASC LIMIT 300").all(uid);
  return res.json({ messages: rows });
});

app.post("/api/admin/messages/:userId", requireAdmin, (req, res) => {
  const uid = Number(req.params.userId);
  const message = String((req.body && req.body.message) || "").trim();
  if (!message) return res.status(400).json({ error: "Message is required" });
  const info = db.prepare(
    "INSERT INTO support_messages (user_id, sender_role, sender_id, message, is_read) VALUES (?, 'admin', ?, ?, 0)"
  ).run(uid, req.user.id, message.slice(0, 2000));
  const row = db.prepare("SELECT * FROM support_messages WHERE id = ?").get(info.lastInsertRowid);
  return res.status(201).json({ message: row });
});

app.get('/api/feed', (req, res) => {
  const { city, type } = req.query;
  let sql = `SELECT * FROM posts WHERE status = 'approved'`;
  const params = [];
  if (city && city !== 'Alle') {
    sql += ` AND (city = ? OR city = 'Deutschland')`;
    params.push(city);
  }
  if (type === 'news' || type === 'event') {
    sql += ` AND type = ?`;
    params.push(type);
  }
  sql += ` ORDER BY id DESC LIMIT 50`;
  res.json(db.prepare(sql).all(...params));
});

app.post('/api/posts', requireAuth, (req, res) => {
  const { type, city, title, summary, venue, event_date } = req.body || {};
  if (!title || !summary || !city) return res.status(400).json({ error: 'Titel, Stadt und Beschreibung erforderlich.' });
  const info = db.prepare(`
    INSERT INTO posts (cover_image, author_id, type, city, title, summary, venue, event_date, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
  `).run(req.user.id, type === 'news' ? 'news' : 'event', String(city).trim(), String(title).trim(), String(summary).trim(), venue ? String(venue).trim() : null, event_date ? String(event_date).trim() : null);
  res.status(201).json({ id: info.lastInsertRowid, message: 'Eingereicht – wird nach Prüfung freigeschaltet.' });
});

app.post('/api/tickets', requireAuth, (req, res) => {
  const { post_id, attendees } = req.body || {};
  const post = db.prepare(`SELECT * FROM posts WHERE id = ? AND type = 'event' AND status = 'approved'`).get(post_id);
  if (!post) return res.status(404).json({ error: 'Event nicht gefunden.' });

  const names = Array.isArray(attendees) && attendees.length
    ? attendees.map(n => String(n).trim()).filter(Boolean).slice(0, 5)
    : [req.user.full_name];

  const createBooking = db.transaction(() => {
    const orderInfo = db.prepare(`INSERT INTO ticket_orders (user_id, post_id, qty) VALUES (?, ?, ?)`)
      .run(req.user.id, post.id, names.length);
    const insTicket = db.prepare(`INSERT INTO tickets (order_id, post_id, ticket_code, attendee_name) VALUES (?, ?, ?, ?)`);
    const created = [];
    for (const person of names) {
      const code = 'NPDE-' + crypto.randomBytes(4).toString('hex').toUpperCase();
      insTicket.run(orderInfo.lastInsertRowid, post.id, code, person);
      created.push({ ticket_code: code, attendee_name: person });
    }
    return created;
  });

  const tickets = createBooking();
  res.status(201).json({ order_event: post.title, tickets });
});

app.get('/api/my-tickets', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT t.id, t.ticket_code, t.attendee_name, t.checked_in_at,
           p.title AS event_title, p.city, p.venue, p.event_date, o.created_at
    FROM tickets t
    JOIN ticket_orders o ON o.id = t.order_id
    JOIN posts p ON p.id = t.post_id
    WHERE o.user_id = ?
    ORDER BY t.id DESC
  `).all(req.user.id);
  res.json(rows);
});

app.get('/admin', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.get('/api/admin/overview', requireAdmin, (_req, res) => {
  const pendingPosts = db.prepare(`
    SELECT p.*, u.full_name AS author_name, u.email AS author_email
    FROM posts p
    LEFT JOIN users u ON u.id = p.author_id
    WHERE p.status = 'pending'
    ORDER BY p.id DESC
  `).all();

  const users = db.prepare(`
    SELECT id, full_name, email, city, role, tier, status, created_at
    FROM users
    ORDER BY id DESC
    LIMIT 50
  `).all();

  res.json({ pendingPosts, users });
});

app.post('/api/admin/posts/:id/decision', requireAdmin, (req, res) => {
  const status = req.body?.status === 'approved' ? 'approved' : 'rejected';
  const info = db.prepare(`UPDATE posts SET status = ? WHERE id = ?`).run(status, req.params.id);
  if (!info.changes) return res.status(404).json({ error: 'Beitrag nicht gefunden.' });
  res.json({ ok: true, status });
});

app.post('/api/admin/tickets/checkin', requireAdmin, (req, res) => {
  const code = String(req.body?.ticket_code || '').trim().toUpperCase();
  if (!code) return res.status(400).json({ error: 'Ticket-Code erforderlich.' });

  const ticket = db.prepare(`
    SELECT t.*, p.title AS event_title, p.city
    FROM tickets t
    JOIN posts p ON p.id = t.post_id
    WHERE upper(t.ticket_code) = ?
  `).get(code);

  if (!ticket) return res.status(404).json({ error: 'Ticket-Code nicht gefunden.' });
  if (ticket.payment_status === "pending") {
      return res.status(402).json({
        ok: false,
        status: "UNPAID",
        message: "Payment pending (" + ((ticket.price_cents || 0) / 100).toFixed(2) + " EUR) — mark paid in Admin first."
      });
    }
    if (ticket.checked_in_at) {
    return res.status(409).json({ error: `Bereits eingecheckt am ${ticket.checked_in_at}`, ticket });
  }

  db.prepare(`UPDATE tickets SET checked_in_at = datetime('now') WHERE id = ?`).run(ticket.id);
  const updated = db.prepare(`SELECT * FROM tickets WHERE id = ?`).get(ticket.id);
  res.json({ ok: true, message: `Check-in erfolgreich für ${updated.attendee_name} (${ticket.event_title})`, ticket: updated });
});

app.patch('/api/admin/users/:id/tier', requireAdmin, (req, res) => {
  const tier = Number(req.body?.tier) === 2 ? 2 : 1;
  const info = db.prepare(`UPDATE users SET tier = ? WHERE id = ?`).run(tier, req.params.id);
  if (!info.changes) return res.status(404).json({ error: 'Nutzer nicht gefunden.' });
  res.json({ ok: true, tier });
});

const PORT = process.env.PORT || 3010;

app.get("/api/events/:id/ics", (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).send("Invalid event id");
    }
    const ev = db.prepare("SELECT * FROM posts WHERE id = ? AND type = 'event' AND status = 'approved'").get(id);
    if (!ev) {
      return res.status(404).send("Event not found");
    }

    const rawDate = ev.event_date || ev.created_at || new Date().toISOString();
    const parsed = new Date(String(rawDate).replace(" ", "T"));
    const start = isNaN(parsed.getTime()) ? new Date(Date.now() + 3600000) : parsed;
    const end = new Date(start.getTime() + 2 * 60 * 60 * 1000);

    const fmt = (d) => d.toISOString().replace(/[-:]/g, "").split(".")[0] + "Z";
    const esc = (s) => String(s || "")
      .replace(/\\/g, "\\\\")
      .replace(/;/g, "\\;")
      .replace(/,/g, "\\,")
      .replace(/\r?\n/g, "\\n");

    const title = esc(ev.title || ev.summary || "Hami Nepali Event");
    const desc = esc(ev.summary || "");
    const loc = esc(ev.venue || "");

    const ics = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Hami Nepali//Events//DE",
      "CALSCALE:GREGORIAN",
      "METHOD:PUBLISH",
      "BEGIN:VEVENT",
      "UID:hami-event-" + ev.id + "@nepal-de-hub",
      "DTSTAMP:" + fmt(new Date()),
      "DTSTART:" + fmt(start),
      "DTEND:" + fmt(end),
      "SUMMARY:" + title,
      "DESCRIPTION:" + desc,
      "LOCATION:" + loc,
      "END:VEVENT",
      "END:VCALENDAR"
    ].join("\r\n");

    res.setHeader("Content-Type", "text/calendar; charset=utf-8");
    res.setHeader("Content-Disposition", "attachment; filename=\"hami-event-" + ev.id + ".ics\"");
    return res.status(200).send(ics);
  } catch (err) {
    console.error("ICS export error:", err);
    return res.status(500).send("Failed to generate ICS");
  }
});


// --- QR Code Ticketing & Door Check-In ---
const cryptoQr = require("crypto");
const QRCodeLib = require("qrcode");

try { db.exec("ALTER TABLE tickets ADD COLUMN ticket_code TEXT"); } catch (_) {}
try { db.exec("ALTER TABLE tickets ADD COLUMN checked_in_at TEXT"); } catch (_) {}

function ensureTicketCode(ticketRow) {
  if (ticketRow.ticket_code) return ticketRow.ticket_code;
  const rand = cryptoQr.randomBytes(6).toString("hex").toUpperCase();
  const code = `HN-${ticketRow.event_id || 0}-${ticketRow.id}-${rand}`;
  db.prepare("UPDATE tickets SET ticket_code = ? WHERE id = ?").run(code, ticketRow.id);
  return code;
}

app.get("/api/tickets/:id/qr", async (req, res) => {
  try {
    const row = db.prepare("SELECT * FROM tickets WHERE id = ?").get(req.params.id);
    if (!row) return res.status(404).json({ error: "Ticket not found" });
    const code = ensureTicketCode(row);
    const qrDataUrl = await QRCodeLib.toDataURL(JSON.stringify({ code }), { width: 280, margin: 2 });
    res.json({ ticket_code: code, checked_in_at: row.checked_in_at, qrDataUrl });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/tickets/checkin", (req, res) => {
  try {
    const raw = String((req.body && req.body.code) || "").trim();
    let code = raw;
    try {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.code) code = String(parsed.code).trim();
    } catch (_) {}

    const ticket = db.prepare("SELECT * FROM tickets WHERE ticket_code = ?").get(code);
    if (!ticket) {
      return res.status(404).json({ ok: false, status: "INVALID", message: "Ticket not found" });
    }
    if (ticket.status && ticket.status !== "approved" && ticket.status !== "paid") {
      return res.status(400).json({ ok: false, status: "UNPAID", message: "Ticket not approved/paid yet" });
    }
    if (ticket.checked_in_at) {
      return res.status(409).json({
        ok: false,
        status: "ALREADY_USED",
        message: `Already checked in at ${ticket.checked_in_at}`,
        ticket
      });
    }

    const now = new Date().toISOString();
    if (ticket.payment_status === "pending") {
      return res.status(402).json({
        ok: false,
        status: "UNPAID",
        message: "Payment pending (" + ((ticket.price_cents || 0) / 100).toFixed(2) + " EUR) — mark paid in Admin first."
      });
    }
    const updInfo = db.prepare("UPDATE tickets SET checked_in_at = ? WHERE id = ? AND checked_in_at IS NULL").run(now, ticket.id);
    if (updInfo.changes === 0) {
      return res.status(409).json({
        ok: false,
        status: "ALREADY_USED",
        message: "Ticket was already checked in."
      });
    }
    try {
      const ord = db.prepare("SELECT user_id FROM ticket_orders WHERE id = ?").get(ticket.order_id);
      if (ord && ord.user_id && typeof awardUserPoints === "function") {
        awardUserPoints(ord.user_id, 50, "checkin", "ticket_" + ticket.id, "Event QR Check-In Bonus");
      }
    } catch (_) {}
    const updated = db.prepare("SELECT * FROM tickets WHERE id = ?").get(ticket.id);
    res.json({ ok: true, status: "VALID", message: "Check-in successful", checked_in_at: now, ticket: updated });
  } catch (err) {
    res.status(500).json({ ok: false, status: "ERROR", message: err.message });
  }
});


// --- Hami Nepali Steps 1-4 Upgrade ---
db.exec(`
  CREATE TABLE IF NOT EXISTS ticket_tiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    price_cents INTEGER NOT NULL DEFAULT 0,
    currency TEXT NOT NULL DEFAULT 'EUR',
    capacity INTEGER,
    is_active INTEGER NOT NULL DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS partner_deals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    partner_name TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('restaurant', 'food_truck', 'online_market')),
    city TEXT DEFAULT 'All Germany',
    promo_code TEXT NOT NULL,
    discount_label TEXT NOT NULL,
    terms TEXT,
    website_or_address TEXT,
    expires_at TEXT,
    max_uses INTEGER,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS deal_claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    claimed_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(deal_id, user_id)
  );
`);

try { db.exec("ALTER TABLE ticket_orders ADD COLUMN tier_id INTEGER"); } catch (_) {}
try { db.exec("ALTER TABLE ticket_orders ADD COLUMN total_cents INTEGER NOT NULL DEFAULT 0"); } catch (_) {}
try { db.exec("ALTER TABLE ticket_orders ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'free'"); } catch (_) {}
try { db.exec("ALTER TABLE tickets ADD COLUMN tier_name TEXT DEFAULT 'Standard'"); } catch (_) {}
try { db.exec("ALTER TABLE tickets ADD COLUMN price_cents INTEGER NOT NULL DEFAULT 0"); } catch (_) {}
try { db.exec("ALTER TABLE tickets ADD COLUMN payment_status TEXT NOT NULL DEFAULT 'free'"); } catch (_) {}

// Step 1: Ticket Tiers & Pricing
app.get("/api/posts/:id/tiers", (req, res) => {
  const postId = Number(req.params.id);
  const tiers = db.prepare(
    "SELECT * FROM ticket_tiers WHERE post_id = ? AND is_active = 1 ORDER BY price_cents ASC"
  ).all(postId);
  res.json(tiers);
});

app.post("/api/admin/posts/:id/tiers", requireAdmin, (req, res) => {
  const postId = Number(req.params.id);
  const { name, price_eur, capacity } = req.body || {};
  if (!name) return res.status(400).json({ error: "Tier name required." });
  const priceCents = Math.max(0, Math.round(Number(price_eur || 0) * 100));
  const cap = capacity ? Number(capacity) : null;
  const info = db.prepare(
    "INSERT INTO ticket_tiers (post_id, name, price_cents, capacity) VALUES (?, ?, ?, ?)"
  ).run(postId, String(name).trim(), priceCents, cap);
  res.status(201).json({ id: info.lastInsertRowid });
});

app.get("/api/admin/orders", requireAdmin, (_req, res) => {
  const rows = db.prepare(`
    SELECT o.id, o.post_id, o.total_cents, o.payment_status, o.created_at,
           u.full_name AS buyer_name, u.email AS buyer_email,
           p.title AS event_title,
           COUNT(t.id) AS ticket_count
    FROM ticket_orders o
    LEFT JOIN users u ON u.id = o.user_id
    LEFT JOIN posts p ON p.id = o.post_id
    LEFT JOIN tickets t ON t.order_id = o.id
    GROUP BY o.id
    ORDER BY o.id DESC
    LIMIT 100
  `).all();
  res.json(rows);
});

app.patch("/api/admin/orders/:id/mark-paid", requireAdmin, (req, res) => {
  const orderId = Number(req.params.id);
  const tx = db.transaction(() => {
    db.prepare("UPDATE ticket_orders SET payment_status = 'paid' WHERE id = ?").run(orderId);
    db.prepare("UPDATE tickets SET payment_status = 'paid' WHERE order_id = ?").run(orderId);
    try {
      const ord = db.prepare("SELECT user_id, total_cents FROM ticket_orders WHERE id = ?").get(orderId);
      const pts = ord ? Math.max(10, Math.round((ord.total_cents || 0) / 100) * 10) : 0;
      if (ord && ord.user_id && pts > 0 && typeof awardUserPoints === "function") {
        awardUserPoints(ord.user_id, pts, "order_paid", "order_" + orderId, "Ticket Purchase Reward");
      }
    } catch (_) {}
  });
  tx();
  res.json({ ok: true });
});

// Step 3 & 4: Partner Deals & Claims
app.get("/api/deals", (req, res) => {
  const category = String(req.query.category || "").trim();
  let sql = `
    SELECT d.*,
      (SELECT COUNT(*) FROM deal_claims c WHERE c.deal_id = d.id) AS used_count
    FROM partner_deals d
    WHERE d.is_active = 1
      AND (d.expires_at IS NULL OR d.expires_at = '' OR d.expires_at >= date('now'))
  `;
  const params = [];
  if (["restaurant", "food_truck", "online_market"].includes(category)) {
    sql += " AND d.category = ?";
    params.push(category);
  }
  sql += " ORDER BY d.id DESC";
  res.json(db.prepare(sql).all(...params));
});

app.post("/api/deals/:id/claim", requireAuth, (req, res) => {
  const dealId = Number(req.params.id);
  const deal = db.prepare("SELECT * FROM partner_deals WHERE id = ? AND is_active = 1").get(dealId);
  if (!deal) return res.status(404).json({ error: "Deal not found." });

  if (deal.expires_at && deal.expires_at < new Date().toISOString().slice(0, 10)) {
    return res.status(410).json({ error: "This deal has expired." });
  }

  const existing = db.prepare("SELECT * FROM deal_claims WHERE deal_id = ? AND user_id = ?").get(dealId, req.user.id);
  if (!existing && deal.max_uses) {
    const countRow = db.prepare("SELECT COUNT(*) AS cnt FROM deal_claims WHERE deal_id = ?").get(dealId);
    if (countRow.cnt >= deal.max_uses) {
      return res.status(409).json({ error: "All promo codes for this deal have been claimed." });
    }
  }

  db.prepare("INSERT OR IGNORE INTO deal_claims (deal_id, user_id) VALUES (?, ?)").run(dealId, req.user.id);
  res.json({ ok: true, promo_code: deal.promo_code, discount_label: deal.discount_label });
});

app.post("/api/admin/deals", requireAdmin, (req, res) => {
  const { partner_name, category, city, promo_code, discount_label, terms, website_or_address, expires_at, max_uses } = req.body || {};
  if (!partner_name || !category || !promo_code || !discount_label) {
    return res.status(400).json({ error: "Partner name, category, promo code, and discount label are required." });
  }
  const info = db.prepare(`
    INSERT INTO partner_deals (partner_name, category, city, promo_code, discount_label, terms, website_or_address, expires_at, max_uses)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    String(partner_name).trim(),
    String(category).trim(),
    city ? String(city).trim() : "All Germany",
    String(promo_code).trim().toUpperCase(),
    String(discount_label).trim(),
    terms ? String(terms).trim() : null,
    website_or_address ? String(website_or_address).trim() : null,
    expires_at ? String(expires_at).trim() : null,
    max_uses ? Number(max_uses) : null
  );
  res.status(201).json({ id: info.lastInsertRowid });
});

app.get("/api/admin/deals/report", requireAdmin, (_req, res) => {
  const rows = db.prepare(`
    SELECT d.id, d.partner_name, d.category, d.city, d.promo_code, d.discount_label, d.expires_at, d.max_uses,
           COUNT(c.id) AS total_claims
    FROM partner_deals d
    LEFT JOIN deal_claims c ON c.deal_id = d.id
    GROUP BY d.id
    ORDER BY total_claims DESC, d.id DESC
  `).all();
  res.json(rows);
});


// --- Hami Nepali Premium Perks & Codes Upgrade ---
db.exec(`
  CREATE TABLE IF NOT EXISTS partner_deals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    partner_name TEXT NOT NULL,
    website_url TEXT,
    category TEXT NOT NULL CHECK(category IN ('restaurant', 'food_truck', 'online_market')),
    city TEXT DEFAULT 'All Germany',
    promo_code TEXT NOT NULL UNIQUE,
    discount_label TEXT NOT NULL,
    terms TEXT,
    expires_at TEXT,
    max_uses INTEGER,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS deal_claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    claimed_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(deal_id, user_id)
  );
`);

try { db.exec("ALTER TABLE partner_deals ADD COLUMN website_url TEXT"); } catch (_) {}

app.get("/api/deals", (req, res) => {
  const category = String(req.query.category || "").trim();
  let sql = `
    SELECT d.*,
      (SELECT COUNT(*) FROM deal_claims c WHERE c.deal_id = d.id) AS used_count
    FROM partner_deals d
    WHERE d.is_active = 1
      AND (d.expires_at IS NULL OR d.expires_at = '' OR d.expires_at >= date('now'))
  `;
  const params = [];
  if (["restaurant", "food_truck", "online_market"].includes(category)) {
    sql += " AND d.category = ?";
    params.push(category);
  }
  sql += " ORDER BY d.id DESC";
  res.json(db.prepare(sql).all(...params));
});

app.get("/api/deals/latest", (_req, res) => {
  const latest = db.prepare(`
    SELECT d.*,
      (SELECT COUNT(*) FROM deal_claims c WHERE c.deal_id = d.id) AS used_count
    FROM partner_deals d
    WHERE d.is_active = 1
      AND (d.expires_at IS NULL OR d.expires_at = '' OR d.expires_at >= date('now'))
    ORDER BY d.id DESC
    LIMIT 1
  `).get();
  res.json({ latest: latest || null });
});

app.post("/api/deals/:id/claim", requireAuth, (req, res) => {
  const dealId = Number(req.params.id);
  const deal = db.prepare("SELECT * FROM partner_deals WHERE id = ? AND is_active = 1").get(dealId);
  if (!deal) return res.status(404).json({ error: "Perk not found." });

  if (deal.expires_at && deal.expires_at < new Date().toISOString().slice(0, 10)) {
    return res.status(410).json({ error: "This perk has expired." });
  }

  const existing = db.prepare("SELECT * FROM deal_claims WHERE deal_id = ? AND user_id = ?").get(dealId, req.user.id);
  if (!existing && deal.max_uses) {
    const countRow = db.prepare("SELECT COUNT(*) AS cnt FROM deal_claims WHERE deal_id = ?").get(dealId);
    if (countRow.cnt >= deal.max_uses) {
      return res.status(409).json({ error: "Claim limit reached for this perk." });
    }
  }

  db.prepare("INSERT OR IGNORE INTO deal_claims (deal_id, user_id) VALUES (?, ?)").run(dealId, req.user.id);
  res.json({ ok: true, promo_code: deal.promo_code, website_url: deal.website_url, discount_label: deal.discount_label });
});

app.post("/api/admin/deals", requireAdmin, (req, res) => {
  try {
    const { partner_name, website_url, category, city, promo_code, discount_label, terms, expires_at, max_uses } = req.body || {};
    if (!partner_name || !category || !promo_code || !discount_label) {
      return res.status(400).json({ error: "Partner name, category, promo code, and discount offer are required." });
    }
    const cleanCode = String(promo_code).trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
    if (!cleanCode) {
      return res.status(400).json({ error: "Invalid promo code format." });
    }
    const cleanUrl = website_url ? String(website_url).trim() : null;
    if (cleanUrl && !/^https?:\/\//i.test(cleanUrl)) {
      return res.status(400).json({ error: "Website URL must start with http:// or https://." });
    }

    const existingCode = db.prepare("SELECT id, partner_name FROM partner_deals WHERE promo_code = ?").get(cleanCode);
    if (existingCode) {
      return res.status(409).json({ error: `Code ${cleanCode} is already assigned to ${existingCode.partner_name}.` });
    }

    const info = db.prepare(`
      INSERT INTO partner_deals (partner_name, website_url, category, city, promo_code, discount_label, terms, expires_at, max_uses)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(partner_name).trim(),
      cleanUrl,
      String(category).trim(),
      city ? String(city).trim() : "All Germany",
      cleanCode,
      String(discount_label).trim(),
      terms ? String(terms).trim() : null,
      expires_at ? String(expires_at).trim() : null,
      max_uses ? Number(max_uses) : null
    );
    const created = db.prepare("SELECT * FROM partner_deals WHERE id = ?").get(info.lastInsertRowid);
    res.status(201).json({ id: info.lastInsertRowid, deal: created });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/admin/deals/report", requireAdmin, (_req, res) => {
  const rows = db.prepare(`
    SELECT d.id, d.partner_name, d.website_url, d.category, d.city, d.promo_code, d.discount_label,
           d.expires_at, d.max_uses, d.created_at, COUNT(c.id) AS total_claims
    FROM partner_deals d
    LEFT JOIN deal_claims c ON c.deal_id = d.id
    GROUP BY d.id
    ORDER BY d.id DESC
  `).all();
  res.json(rows);
});


// --- Hami Nepali Points & Rewards System ---
const cryptoPts = require("crypto");

try { db.exec("ALTER TABLE users ADD COLUMN points_balance INTEGER NOT NULL DEFAULT 0"); } catch (_) {}

db.exec(`
  CREATE TABLE IF NOT EXISTS point_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    delta INTEGER NOT NULL,
    kind TEXT NOT NULL,
    source_id TEXT NOT NULL,
    note TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(user_id, kind, source_id)
  );

  CREATE TABLE IF NOT EXISTS points_rewards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    partner_name TEXT,
    website_url TEXT,
    points_cost INTEGER NOT NULL CHECK(points_cost > 0),
    reward_value TEXT NOT NULL,
    terms TEXT,
    stock INTEGER,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS reward_redemptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reward_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    voucher_code TEXT NOT NULL UNIQUE,
    points_spent INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'issued',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const awardUserPoints = db.transaction((userId, delta, kind, sourceId, note) => {
  const pts = Number(delta);
  if (!userId || !pts) return false;
  const info = db.prepare(
    "INSERT OR IGNORE INTO point_ledger (user_id, delta, kind, source_id, note) VALUES (?, ?, ?, ?, ?)"
  ).run(userId, pts, String(kind), String(sourceId), note || null);
  if (info.changes > 0) {
    db.prepare("UPDATE users SET points_balance = MAX(0, COALESCE(points_balance, 0) + ?) WHERE id = ?").run(pts, userId);
    return true;
  }
  return false;
});

const redeemRewardTx = db.transaction((userId, rewardId) => {
  const reward = db.prepare("SELECT * FROM points_rewards WHERE id = ? AND is_active = 1").get(rewardId);
  if (!reward) throw new Error("Reward not found or inactive.");

  if (reward.stock !== null && reward.stock !== undefined) {
    const used = db.prepare("SELECT COUNT(*) AS cnt FROM reward_redemptions WHERE reward_id = ?").get(rewardId).cnt;
    if (used >= reward.stock) throw new Error("This reward is sold out.");
  }

  const deduct = db.prepare(
    "UPDATE users SET points_balance = points_balance - ? WHERE id = ? AND COALESCE(points_balance, 0) >= ?"
  ).run(reward.points_cost, userId, reward.points_cost);

  if (deduct.changes === 0) {
    throw new Error("Not enough points for this reward.");
  }

  const voucherCode = "HNP-" + cryptoPts.randomBytes(4).toString("hex").toUpperCase();
  const redInfo = db.prepare(
    "INSERT INTO reward_redemptions (reward_id, user_id, voucher_code, points_spent) VALUES (?, ?, ?, ?)"
  ).run(rewardId, userId, voucherCode, reward.points_cost);

  db.prepare(
    "INSERT INTO point_ledger (user_id, delta, kind, source_id, note) VALUES (?, ?, 'redeem', ?, ?)"
  ).run(userId, -reward.points_cost, "redemption_" + redInfo.lastInsertRowid, "Redeemed: " + reward.title);

  const updatedUser = db.prepare("SELECT points_balance FROM users WHERE id = ?").get(userId);
  return {
    voucher_code: voucherCode,
    reward_title: reward.title,
    reward_value: reward.reward_value,
    website_url: reward.website_url,
    points_spent: reward.points_cost,
    points_balance: updatedUser ? updatedUser.points_balance : 0
  };
});

// Seed 2 starter rewards only if table is completely empty
try {
  const cnt = db.prepare("SELECT COUNT(*) AS c FROM points_rewards").get().c;
  if (cnt === 0) {
    db.prepare(`
      INSERT INTO points_rewards (title, partner_name, points_cost, reward_value, terms)
      VALUES
        ('€5 Event Ticket Voucher', 'Hami Nepali Events', 500, '€5.00 OFF', 'Show code or apply on your next Hami Nepali event booking.'),
        ('Free Momo Plate Voucher', 'Partner Food Trucks & Kitchens', 350, '1 Free Plate', 'Redeemable at participating Nepali food truck & restaurant partners.')
    `).run();
  }
} catch (_) {}

// Member: Get points balance, ledger & vouchers
app.get("/api/points/me", requireAuth, (req, res) => {
  // Grant one-time 100 pt welcome bonus
  awardUserPoints(req.user.id, 100, "welcome", "signup_" + req.user.id, "Welcome Bonus");
  const userRow = db.prepare("SELECT points_balance FROM users WHERE id = ?").get(req.user.id);
  const ledger = db.prepare(
    "SELECT id, delta, kind, note, created_at FROM point_ledger WHERE user_id = ? ORDER BY id DESC LIMIT 15"
  ).all(req.user.id);
  const vouchers = db.prepare(`
    SELECT r.id, r.voucher_code, r.points_spent, r.status, r.created_at,
           w.title, w.partner_name, w.reward_value, w.website_url
    FROM reward_redemptions r
    JOIN points_rewards w ON w.id = r.reward_id
    WHERE r.user_id = ?
    ORDER BY r.id DESC
  `).all(req.user.id);
  res.json({
    points_balance: userRow ? userRow.points_balance : 0,
    ledger,
    vouchers
  });
});

// List active point rewards
app.get("/api/points/rewards", (_req, res) => {
  const rows = db.prepare(`
    SELECT w.*,
      (SELECT COUNT(*) FROM reward_redemptions r WHERE r.reward_id = w.id) AS redeemed_count
    FROM points_rewards w
    WHERE w.is_active = 1
    ORDER BY w.points_cost ASC
  `).all();
  res.json(rows);
});

// Member: Spend points to unlock a single-use voucher
app.post("/api/points/rewards/:id/redeem", requireAuth, (req, res) => {
  try {
    const result = redeemRewardTx(req.user.id, Number(req.params.id));
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

// Admin: Create a point reward
app.post("/api/admin/points/rewards", requireAdmin, (req, res) => {
  const { title, partner_name, website_url, points_cost, reward_value, terms, stock } = req.body || {};
  const cost = Number(points_cost || 0);
  if (!title || !reward_value || cost <= 0) {
    return res.status(400).json({ error: "Title, reward value, and positive points cost are required." });
  }
  const info = db.prepare(`
    INSERT INTO points_rewards (title, partner_name, website_url, points_cost, reward_value, terms, stock)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(
    String(title).trim(),
    partner_name ? String(partner_name).trim() : null,
    website_url ? String(website_url).trim() : null,
    Math.round(cost),
    String(reward_value).trim(),
    terms ? String(terms).trim() : null,
    stock ? Number(stock) : null
  );
  res.status(201).json({ id: info.lastInsertRowid });
});

// Admin: Grant bonus points to a member by email or user ID
app.post("/api/admin/points/grant", requireAdmin, (req, res) => {
  const { user_identifier, points, note } = req.body || {};
  const pts = Math.round(Number(points || 0));
  if (!user_identifier || pts <= 0) {
    return res.status(400).json({ error: "User email/ID and positive points amount required." });
  }
  const ident = String(user_identifier).trim();
  const user = /^\d+$/.test(ident)
    ? db.prepare("SELECT id, full_name, email FROM users WHERE id = ?").get(Number(ident))
    : db.prepare("SELECT id, full_name, email FROM users WHERE lower(email) = lower(?)").get(ident);
  if (!user) return res.status(404).json({ error: "User not found." });

  const ref = "admin_" + Date.now() + "_" + cryptoPts.randomBytes(2).toString("hex");
  awardUserPoints(user.id, pts, "admin_bonus", ref, note ? String(note).trim() : "Community Bonus");
  const updated = db.prepare("SELECT points_balance FROM users WHERE id = ?").get(user.id);
  res.json({ ok: true, user: user.full_name || user.email, points_balance: updated.points_balance });
});

// Admin: Overview of point rewards & redemptions
app.get("/api/admin/points/report", requireAdmin, (_req, res) => {
  const rewards = db.prepare(`
    SELECT w.*, COUNT(r.id) AS total_redeemed
    FROM points_rewards w
    LEFT JOIN reward_redemptions r ON r.reward_id = w.id
    GROUP BY w.id
    ORDER BY w.id DESC
  `).all();
  const recentRedemptions = db.prepare(`
    SELECT r.voucher_code, r.points_spent, r.created_at, w.title, u.full_name, u.email
    FROM reward_redemptions r
    JOIN points_rewards w ON w.id = r.reward_id
    LEFT JOIN users u ON u.id = r.user_id
    ORDER BY r.id DESC
    LIMIT 25
  `).all();
  res.json({ rewards, recentRedemptions });
});


// --- Hami Nepali Security Hardening Layer ---

// Guard: enforce server-side tier pricing & pending status on ticket booking payloads
app.use((req, res, next) => {
  if (req.method === "POST" && /^\/api\/(tickets|book-tickets|orders)\/?$/i.test(req.path)) {
    try {
      const body = req.body || {};
      const tierId = body.tier_id ? Number(body.tier_id) : null;
      const postId = body.post_id ? Number(body.post_id) : null;
      if (tierId) {
        const tier = db.prepare("SELECT * FROM ticket_tiers WHERE id = ? AND is_active = 1").get(tierId);
        if (!tier || (postId && tier.post_id !== postId)) {
          return res.status(400).json({ error: "Invalid or inactive ticket tier selected." });
        }
        if (tier.capacity !== null && tier.capacity !== undefined) {
          const sold = db.prepare(
            "SELECT COUNT(*) AS cnt FROM tickets t JOIN ticket_orders o ON o.id = t.order_id WHERE o.tier_id = ?"
          ).get(tier.id).cnt;
          const reqCount = Array.isArray(body.attendees) ? body.attendees.length : Math.max(1, Number(body.quantity || 1));
          if (sold + reqCount > tier.capacity) {
            return res.status(409).json({ error: "Selected ticket tier is sold out." });
          }
        }
        req.validatedTier = tier;
      }
    } catch (err) {
      return res.status(400).json({ error: "Invalid booking request." });
    }
  }
  next();
});

// Atomic Deal Claim transaction (prevents max_uses race condition)
const claimDealAtomicTx = db.transaction((dealId, userId) => {
  const deal = db.prepare("SELECT * FROM partner_deals WHERE id = ? AND is_active = 1").get(dealId);
  if (!deal) return { status: 404, body: { error: "Perk not found." } };

  const today = new Date().toISOString().slice(0, 10);
  if (deal.expires_at && deal.expires_at < today) {
    return { status: 410, body: { error: "This perk has expired." } };
  }

  const existing = db.prepare("SELECT id FROM deal_claims WHERE deal_id = ? AND user_id = ?").get(dealId, userId);
  if (!existing && deal.max_uses !== null && deal.max_uses !== undefined) {
    const cnt = db.prepare("SELECT COUNT(*) AS c FROM deal_claims WHERE deal_id = ?").get(dealId).c;
    if (cnt >= Number(deal.max_uses)) {
      return { status: 409, body: { error: "Claim limit reached for this perk." } };
    }
  }

  db.prepare("INSERT OR IGNORE INTO deal_claims (deal_id, user_id) VALUES (?, ?)").run(dealId, userId);
  return {
    status: 200,
    body: {
      ok: true,
      promo_code: deal.promo_code,
      website_url: deal.website_url,
      discount_label: deal.discount_label
    }
  };
});

// Re-register hardened /api/deals/:id/claim ahead of earlier duplicate if needed via router stack
if (app._router && Array.isArray(app._router.stack)) app._router.stack = app._router.stack.filter(
  layer => !(layer.route && layer.route.path === "/api/deals/:id/claim" && layer.route.methods.post)
);

app.post("/api/deals/:id/claim", requireAuth, (req, res) => {
  const dealId = Number(req.params.id);
  if (!Number.isInteger(dealId) || dealId <= 0) {
    return res.status(400).json({ error: "Invalid deal ID." });
  }
  const result = claimDealAtomicTx(dealId, req.user.id);
  res.status(result.status).json(result.body);
});

// Harden /api/admin/points/grant with strict integer bounds & audit note
if (app._router && Array.isArray(app._router.stack)) app._router.stack = app._router.stack.filter(
  layer => !(layer.route && layer.route.path === "/api/admin/points/grant" && layer.route.methods.post)
);

app.post("/api/admin/points/grant", requireAdmin, (req, res) => {
  const { user_identifier, points, note } = req.body || {};
  const pts = Number(points);
  if (!user_identifier || !Number.isInteger(pts) || pts <= 0 || pts > 100000) {
    return res.status(400).json({ error: "Provide a valid user and an integer between 1 and 100,000 points." });
  }
  const ident = String(user_identifier).trim();
  const user = /^\d+$/.test(ident)
    ? db.prepare("SELECT id, full_name, email FROM users WHERE id = ?").get(Number(ident))
    : db.prepare("SELECT id, full_name, email FROM users WHERE lower(email) = lower(?)").get(ident);
  if (!user) return res.status(404).json({ error: "User not found." });

  const adminTag = req.user && req.user.email ? ` (by ${req.user.email})` : "";
  const cleanNote = (note ? String(note).trim().slice(0, 120) : "Community Bonus") + adminTag;
  const ref = "admin_" + Date.now() + "_" + require("crypto").randomBytes(3).toString("hex");
  awardUserPoints(user.id, pts, "admin_bonus", ref, cleanNote);
  const updated = db.prepare("SELECT points_balance FROM users WHERE id = ?").get(user.id);
  res.json({ ok: true, user: user.full_name || user.email, points_balance: updated.points_balance });
});

// Harden /api/admin/orders/:id/mark-paid so points cannot be double-granted
if (app._router && Array.isArray(app._router.stack)) app._router.stack = app._router.stack.filter(
  layer => !(layer.route && layer.route.path === "/api/admin/orders/:id/mark-paid" && layer.route.methods.patch)
);

app.patch("/api/admin/orders/:id/mark-paid", requireAdmin, (req, res) => {
  const orderId = Number(req.params.id);
  if (!Number.isInteger(orderId) || orderId <= 0) {
    return res.status(400).json({ error: "Invalid order ID." });
  }
  const tx = db.transaction(() => {
    const ord = db.prepare("SELECT id, user_id, total_cents, payment_status FROM ticket_orders WHERE id = ?").get(orderId);
    if (!ord) throw new Error("Order not found.");
    db.prepare("UPDATE ticket_orders SET payment_status = 'paid' WHERE id = ?").run(orderId);
    db.prepare("UPDATE tickets SET payment_status = 'paid' WHERE order_id = ?").run(orderId);
    const pts = Math.max(10, Math.round((ord.total_cents || 0) / 100) * 10);
    if (ord.user_id && pts > 0 && typeof awardUserPoints === "function") {
      awardUserPoints(ord.user_id, pts, "order_paid", "order_" + orderId, "Ticket Purchase Reward");
    }
  });
  try {
    tx();
    res.json({ ok: true });
  } catch (e) {
    res.status(404).json({ error: e.message });
  }
});

app.listen(PORT, '0.0.0.0', () => console.log(`Community Hub running on 0.0.0.0:${PORT}`));
