/**
 * ═══════════════════════════════════════════════════════
 *  ExamSeat Pro — Backend Server
 *  Stack: Node.js + Express.js + MySQL
 *  Author: ExamSeat Pro  |  Version: 1.0
 * ═══════════════════════════════════════════════════════
 */

const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const morgan     = require('morgan');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const mysql      = require('mysql2/promise');
require('dotenv').config();

const app  = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'examseating_secret_key_change_in_prod';

/* ─────────────── Middleware ─────────────── */
app.use(cors({ origin: process.env.FRONTEND_URL || '*' }));
app.use(helmet());
app.use(morgan('dev'));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

/* ─────────────── DB Connection Pool ─────────────── */
const db = mysql.createPool({
  host:     process.env.DB_HOST     || 'localhost',
  user:     process.env.DB_USER     || 'root',
  password: process.env.DB_PASS     || '',
  database: process.env.DB_NAME     || 'exam_seating',
  waitForConnections: true,
  connectionLimit:    10,
  queueLimit:         0,
});

// Test DB connection on startup
(async () => {
  try {
    const conn = await db.getConnection();
    console.log('✅  MySQL connected successfully.');
    conn.release();
  } catch (err) {
    console.error('❌  MySQL connection failed:', err.message);
    process.exit(1);
  }
})();

/* ─────────────── Auth Middleware ─────────────── */
function authMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // "Bearer <token>"
  if (!token) return res.status(401).json({ success: false, message: 'Access token required.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(403).json({ success: false, message: 'Invalid or expired token.' });
  }
}

/* ─────────────── Validation Helpers ─────────────── */
function validateRequired(fields, body) {
  const missing = fields.filter(f => !body[f] && body[f] !== 0);
  return missing.length ? `Missing required fields: ${missing.join(', ')}` : null;
}

/* ═══════════════════════════════════════════════════
   AUTH ROUTES  —  /api/auth
═══════════════════════════════════════════════════ */

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const err = validateRequired(['email','password'], req.body);
    if (err) return res.status(400).json({ success: false, message: err });

    const [rows] = await db.query('SELECT * FROM admin_users WHERE email = ?', [email]);
    if (!rows.length) return res.status(401).json({ success: false, message: 'Invalid credentials.' });

    const admin = rows[0];
    const valid = await bcrypt.compare(password, admin.password_hash);
    if (!valid) return res.status(401).json({ success: false, message: 'Invalid credentials.' });

    const token = jwt.sign(
      { id: admin.id, email: admin.email, role: admin.role },
      JWT_SECRET,
      { expiresIn: '8h' }
    );

    res.json({
      success: true,
      token,
      user: { id: admin.id, name: admin.full_name, email: admin.email, role: admin.role }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// POST /api/auth/change-password
app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    const [rows] = await db.query('SELECT * FROM admin_users WHERE id = ?', [req.user.id]);
    const admin  = rows[0];
    if (!admin) return res.status(404).json({ success: false, message: 'User not found.' });

    const valid = await bcrypt.compare(oldPassword, admin.password_hash);
    if (!valid) return res.status(400).json({ success: false, message: 'Incorrect current password.' });

    const newHash = await bcrypt.hash(newPassword, 12);
    await db.query('UPDATE admin_users SET password_hash = ? WHERE id = ?', [newHash, req.user.id]);
    res.json({ success: true, message: 'Password updated successfully.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ═══════════════════════════════════════════════════
   STUDENT ROUTES  —  /api/students
═══════════════════════════════════════════════════ */

// GET /api/students?branch=CSE&year=3&search=aarav
app.get('/api/students', authMiddleware, async (req, res) => {
  try {
    let query  = 'SELECT * FROM students WHERE 1=1';
    const params = [];

    if (req.query.branch) { query += ' AND branch = ?';              params.push(req.query.branch); }
    if (req.query.year)   { query += ' AND year = ?';                params.push(req.query.year); }
    if (req.query.search) { query += ' AND (name LIKE ? OR roll_no LIKE ?)';
                            params.push(`%${req.query.search}%`, `%${req.query.search}%`); }
    query += ' ORDER BY roll_no ASC';

    const [rows] = await db.query(query, params);
    res.json({ success: true, data: rows, count: rows.length });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// GET /api/students/:id
app.get('/api/students/:id', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM students WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Student not found.' });
    res.json({ success: true, data: rows[0] });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// POST /api/students
app.post('/api/students', authMiddleware, async (req, res) => {
  try {
    const { roll_no, name, branch, year, email, phone } = req.body;
    const err = validateRequired(['roll_no','name','branch','year'], req.body);
    if (err) return res.status(400).json({ success: false, message: err });

    // Check duplicate roll number
    const [exists] = await db.query('SELECT id FROM students WHERE roll_no = ?', [roll_no]);
    if (exists.length) return res.status(409).json({ success: false, message: 'Roll number already exists.' });

    const [result] = await db.query(
      'INSERT INTO students (roll_no, name, branch, year, email, phone) VALUES (?,?,?,?,?,?)',
      [roll_no, name, branch, year, email||null, phone||null]
    );
    res.status(201).json({ success: true, message: 'Student registered.', id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// PUT /api/students/:id
app.put('/api/students/:id', authMiddleware, async (req, res) => {
  try {
    const { name, branch, year, email, phone, status } = req.body;
    await db.query(
      'UPDATE students SET name=?, branch=?, year=?, email=?, phone=?, status=? WHERE id=?',
      [name, branch, year, email, phone, status||'active', req.params.id]
    );
    res.json({ success: true, message: 'Student updated.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// DELETE /api/students/:id
app.delete('/api/students/:id', authMiddleware, async (req, res) => {
  try {
    await db.query('DELETE FROM students WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Student deleted.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ═══════════════════════════════════════════════════
   EXAM HALL ROUTES  —  /api/halls
═══════════════════════════════════════════════════ */

app.get('/api/halls', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM exam_halls ORDER BY name ASC');
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.get('/api/halls/:id', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM exam_halls WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Hall not found.' });
    res.json({ success: true, data: rows[0] });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.post('/api/halls', authMiddleware, async (req, res) => {
  try {
    const { name, building, rows, cols, floor } = req.body;
    const err = validateRequired(['name','building','rows','cols'], req.body);
    if (err) return res.status(400).json({ success: false, message: err });

    const capacity = rows * cols;
    const [result] = await db.query(
      'INSERT INTO exam_halls (name, building, floor, rows, cols, capacity) VALUES (?,?,?,?,?,?)',
      [name, building, floor||1, rows, cols, capacity]
    );
    res.status(201).json({ success: true, message: 'Hall added.', id: result.insertId });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.put('/api/halls/:id', authMiddleware, async (req, res) => {
  try {
    const { name, building, floor, rows, cols, status } = req.body;
    const capacity = rows * cols;
    await db.query(
      'UPDATE exam_halls SET name=?, building=?, floor=?, rows=?, cols=?, capacity=?, status=? WHERE id=?',
      [name, building, floor||1, rows, cols, capacity, status||'active', req.params.id]
    );
    res.json({ success: true, message: 'Hall updated.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.delete('/api/halls/:id', authMiddleware, async (req, res) => {
  try {
    await db.query('DELETE FROM exam_halls WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Hall deleted.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ═══════════════════════════════════════════════════
   SUBJECT ROUTES  —  /api/subjects
═══════════════════════════════════════════════════ */

app.get('/api/subjects', authMiddleware, async (req, res) => {
  try {
    let query = 'SELECT * FROM subjects WHERE 1=1';
    const params = [];
    if (req.query.branch) { query += ' AND branch = ?'; params.push(req.query.branch); }
    if (req.query.year)   { query += ' AND year = ?';   params.push(req.query.year); }
    const [rows] = await db.query(query, params);
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.post('/api/subjects', authMiddleware, async (req, res) => {
  try {
    const { code, name, branch, year, credits } = req.body;
    const err = validateRequired(['code','name','branch','year'], req.body);
    if (err) return res.status(400).json({ success: false, message: err });

    const [exists] = await db.query('SELECT id FROM subjects WHERE code = ?', [code]);
    if (exists.length) return res.status(409).json({ success: false, message: 'Subject code already exists.' });

    const [result] = await db.query(
      'INSERT INTO subjects (code, name, branch, year, credits) VALUES (?,?,?,?,?)',
      [code, name, branch, year, credits||4]
    );
    res.status(201).json({ success: true, message: 'Subject added.', id: result.insertId });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.delete('/api/subjects/:id', authMiddleware, async (req, res) => {
  try {
    await db.query('DELETE FROM subjects WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Subject deleted.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ═══════════════════════════════════════════════════
   EXAM ROUTES  —  /api/exams
═══════════════════════════════════════════════════ */

app.get('/api/exams', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT e.*, s.name AS subject_name, s.code AS subject_code,
             s.branch, s.year, h.name AS hall_name, h.capacity
      FROM exams e
      JOIN subjects s ON e.subject_id = s.id
      JOIN exam_halls h ON e.hall_id = h.id
      ORDER BY e.date ASC, e.time ASC
    `);
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.post('/api/exams', authMiddleware, async (req, res) => {
  try {
    const { subject_id, date, time, duration, hall_id } = req.body;
    const err = validateRequired(['subject_id','date','time','duration','hall_id'], req.body);
    if (err) return res.status(400).json({ success: false, message: err });

    // Conflict check: same hall, same date, same time
    const [conflict] = await db.query(
      'SELECT id FROM exams WHERE hall_id=? AND date=? AND time=?',
      [hall_id, date, time]
    );
    if (conflict.length) return res.status(409).json({ success: false, message: 'Hall already booked for this date and time.' });

    const [result] = await db.query(
      'INSERT INTO exams (subject_id, date, time, duration, hall_id) VALUES (?,?,?,?,?)',
      [subject_id, date, time, duration, hall_id]
    );
    res.status(201).json({ success: true, message: 'Exam scheduled.', id: result.insertId });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.put('/api/exams/:id/status', authMiddleware, async (req, res) => {
  try {
    const { status } = req.body;
    await db.query('UPDATE exams SET status=? WHERE id=?', [status, req.params.id]);
    res.json({ success: true, message: 'Exam status updated.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

app.delete('/api/exams/:id', authMiddleware, async (req, res) => {
  try {
    await db.query('DELETE FROM seating_arrangements WHERE exam_id = ?', [req.params.id]);
    await db.query('DELETE FROM exams WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Exam and its seating arrangements deleted.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ═══════════════════════════════════════════════════
   SEATING ARRANGEMENT ROUTES  —  /api/seating
═══════════════════════════════════════════════════ */

/**
 * SEATING ALLOCATION ALGORITHM:
 * 1. Fetch eligible students (branch + year match subject).
 * 2. Sort by roll number (deterministic ordering).
 * 3. Assign seat positions row-by-row, column-by-column.
 * 4. Generate unique seat label: <HallPrefix>-R<row>C<col>
 * 5. Duplicate prevention via allocated Set.
 * 6. Validate hall capacity is sufficient.
 */
async function generateSeatingArrangement(examId) {
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();

    // 1. Fetch exam details
    const [[exam]] = await conn.query(`
      SELECT e.*, s.branch, s.year, h.rows, h.cols, h.capacity, h.name AS hall_name
      FROM exams e
      JOIN subjects s ON e.subject_id = s.id
      JOIN exam_halls h ON e.hall_id = h.id
      WHERE e.id = ?
    `, [examId]);
    if (!exam) throw new Error('Exam not found.');

    // 2. Get eligible students sorted by roll number
    const [students] = await conn.query(
      'SELECT * FROM students WHERE branch = ? AND year = ? AND status = "active" ORDER BY roll_no ASC',
      [exam.branch, exam.year]
    );
    if (!students.length) throw new Error('No eligible students found.');
    if (students.length > exam.capacity) throw new Error(`Students (${students.length}) exceed hall capacity (${exam.capacity}).`);

    // 3. Delete existing arrangement for this exam
    await conn.query('DELETE FROM seating_arrangements WHERE exam_id = ?', [examId]);

    // 4. Generate seat assignments
    const inserts = [];
    const hallPrefix = exam.hall_name.replace(/\s+/g,'').slice(0,2).toUpperCase();
    let studentIdx = 0;
    const allocated = new Set();

    for (let row = 1; row <= exam.rows && studentIdx < students.length; row++) {
      for (let col = 1; col <= exam.cols && studentIdx < students.length; col++) {
        const student = students[studentIdx];
        if (!allocated.has(student.id)) {
          allocated.add(student.id);
          const seatNo = `${hallPrefix}-R${String(row).padStart(2,'0')}C${String(col).padStart(2,'0')}`;
          inserts.push([examId, student.id, seatNo, row, col]);
          studentIdx++;
        }
      }
    }

    // 5. Bulk insert
    if (inserts.length > 0) {
      await conn.query(
        'INSERT INTO seating_arrangements (exam_id, student_id, seat_no, row_no, col_no) VALUES ?',
        [inserts]
      );
    }

    await conn.commit();
    return { allocated: inserts.length, total: students.length };
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

// POST /api/seating/generate/:examId
app.post('/api/seating/generate/:examId', authMiddleware, async (req, res) => {
  try {
    const result = await generateSeatingArrangement(parseInt(req.params.examId));
    res.json({ success: true, message: `Seating generated: ${result.allocated} seats allocated.`, data: result });
  } catch (err) {
    console.error(err);
    res.status(400).json({ success: false, message: err.message });
  }
});

// GET /api/seating/:examId — Get arrangement for an exam
app.get('/api/seating/:examId', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT sa.seat_no, sa.row_no, sa.col_no,
             s.roll_no, s.name AS student_name, s.branch,
             e.date, e.time, h.name AS hall_name,
             sub.name AS subject_name, sub.code AS subject_code
      FROM seating_arrangements sa
      JOIN students s      ON sa.student_id = s.id
      JOIN exams e         ON sa.exam_id    = e.id
      JOIN exam_halls h    ON e.hall_id     = h.id
      JOIN subjects sub    ON e.subject_id  = sub.id
      WHERE sa.exam_id = ?
      ORDER BY sa.row_no, sa.col_no
    `, [req.params.examId]);
    res.json({ success: true, data: rows, count: rows.length });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// GET /api/seating/student/:rollNo — Search by roll number
app.get('/api/seating/student/:rollNo', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT sa.seat_no, sa.row_no, sa.col_no,
             s.roll_no, s.name AS student_name,
             e.date, e.time, h.name AS hall_name,
             sub.name AS subject_name, sub.code AS subject_code
      FROM seating_arrangements sa
      JOIN students s   ON sa.student_id = s.id
      JOIN exams e      ON sa.exam_id    = e.id
      JOIN exam_halls h ON e.hall_id     = h.id
      JOIN subjects sub ON e.subject_id  = sub.id
      WHERE s.roll_no = ?
      ORDER BY e.date ASC
    `, [req.params.rollNo]);
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

// DELETE /api/seating/:examId — Clear arrangement
app.delete('/api/seating/:examId', authMiddleware, async (req, res) => {
  try {
    await db.query('DELETE FROM seating_arrangements WHERE exam_id = ?', [req.params.examId]);
    res.json({ success: true, message: 'Seating arrangement cleared.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ═══════════════════════════════════════════════════
   DASHBOARD / STATS ROUTES  —  /api/stats
═══════════════════════════════════════════════════ */

app.get('/api/stats', authMiddleware, async (req, res) => {
  try {
    const [[{ total_students }]]  = await db.query('SELECT COUNT(*) AS total_students FROM students WHERE status="active"');
    const [[{ active_halls }]]    = await db.query('SELECT COUNT(*) AS active_halls FROM exam_halls WHERE status="active"');
    const [[{ scheduled_exams }]] = await db.query('SELECT COUNT(*) AS scheduled_exams FROM exams WHERE status="scheduled"');
    const [[{ total_subjects }]]  = await db.query('SELECT COUNT(*) AS total_subjects FROM subjects');
    const [[{ arranged }]]        = await db.query('SELECT COUNT(DISTINCT exam_id) AS arranged FROM seating_arrangements');
    const [[{ total_capacity }]]  = await db.query('SELECT SUM(capacity) AS total_capacity FROM exam_halls WHERE status="active"');

    const [branchStats] = await db.query('SELECT branch, COUNT(*) AS count FROM students GROUP BY branch');
    const [hallStats]   = await db.query(`
      SELECT h.name, h.capacity,
             COUNT(sa.id) AS seated
      FROM exam_halls h
      LEFT JOIN exams e ON e.hall_id = h.id
      LEFT JOIN seating_arrangements sa ON sa.exam_id = e.id
      GROUP BY h.id
    `);

    res.json({
      success: true,
      data: {
        total_students, active_halls, scheduled_exams,
        total_subjects, arranged, total_capacity,
        branch_stats: branchStats,
        hall_stats:   hallStats,
      }
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error.' });
  }
});

/* ─────────────── 404 Handler ─────────────── */
app.use((req, res) => {
  res.status(404).json({ success: false, message: `Route ${req.method} ${req.path} not found.` });
});

/* ─────────────── Global Error Handler ─────────────── */
app.use((err, req, res, _next) => {
  console.error(err.stack);
  res.status(500).json({ success: false, message: 'Internal server error.' });
});

/* ─────────────── Start Server ─────────────── */
app.listen(PORT, () => {
  console.log(`\n🚀  ExamSeat Pro API running at http://localhost:${PORT}`);
  console.log(`📚  Environment: ${process.env.NODE_ENV || 'development'}\n`);
});

module.exports = app;