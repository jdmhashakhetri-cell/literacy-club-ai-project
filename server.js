const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const nodemailer = require('nodemailer');

// ══════════════════════════════════════════
//  INITIALIZATION & CONFIG
// ══════════════════════════════════════════
const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = 'aieduhub_secret_2025';
const DB_PATH = path.join(__dirname, 'db.json');

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// ══════════════════════════════════════════
//  ULTIMATE DATABASE HELPERS (FIXES ENOENT)
// ══════════════════════════════════════════
function readDB() {
  try {
    if (!fs.existsSync(DB_PATH)) {
      const initialData = { 
        users: [], 
        enrollments: [], 
        feedback: [], 
        quiz_results: [] 
      };
      fs.writeFileSync(DB_PATH, JSON.stringify(initialData, null, 2), 'utf-8');
      return initialData;
    }
    const data = fs.readFileSync(DB_PATH, 'utf-8');
    return JSON.parse(data);
  } catch (error) {
    console.error("Database Read Error:", error);
    return { users: [], enrollments: [], feedback: [], quiz_results: [] };
  }
}

function writeDB(data) {
  try {
    fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), 'utf-8');
  } catch (error) {
    console.error("Database Write Error:", error);
  }
}

// ══════════════════════════════════════════
//  MIDDLEWARE
// ══════════════════════════════════════════
app.use(cors());
app.use(express.json());

// Serve static files from both root and public to be safe
app.use(express.static(path.join(__dirname)));
app.use(express.static(path.join(__dirname, 'public')));

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(header.split(' ')[1], JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminMiddleware(req, res, next) {
  if (req.user?.role !== 'admin')
    return res.status(403).json({ error: 'Admin access required' });
  next();
}

function optionalAuth(req, res, next) {
  const header = req.headers.authorization;
  if (header?.startsWith('Bearer ')) {
    try { req.user = jwt.verify(header.split(' ')[1], JWT_SECRET); } catch (_) {}
  }
  next();
}

// ══════════════════════════════════════════
//  COURSE CATALOGUE
// ══════════════════════════════════════════
const COURSES = [
  {
    id: 'intro-ai', title: 'Introduction to AI', tag: 'Beginners', icon: '🤖',
    description: 'Understand what AI really is, how machine learning works, and why it\'s reshaping every industry.',
    lessons: 18, duration: '3 hrs',
    topics: ['What is AI?','History of AI','How Machine Learning Works','Types of AI','Neural Networks','Supervised Learning','Unsupervised Learning','Real-World Applications','AI in Healthcare','AI in Finance','AI in Education','NLP Basics','Computer Vision','AI Tools Today','ChatGPT & LLMs','Effective Prompting','AI Limitations','The Future of AI']
  },
  {
    id: 'ai-families', title: 'AI for Parents & Families', tag: 'Families', icon: '👨‍👩‍👧',
    description: 'Practical guidance to help parents support their children with AI tools — without needing a tech background.',
    lessons: 20, duration: '4 hrs',
    topics: ['Welcome','What AI Tools Are Kids Using?','Screen Time & AI','AI Homework Helpers','Having the AI Talk at Home','Online Safety','Deepfakes & Misinformation','AI & Social Media','Privacy for Children','Setting Boundaries','Educational AI Tools','How Schools Use AI','Supporting Your Child','Activities Ages 6–10','Activities Ages 11–15','Teenagers & AI','Career Implications','Questions for Schools','Family AI Agreement','Action Plan']
  },
  {
    id: 'ai-learning', title: 'AI for Smarter Learning', tag: 'Students 13+', icon: '📚',
    description: 'Use AI as your personal study partner — boost comprehension and learn any subject faster.',
    lessons: 17, duration: '3.5 hrs',
    topics: ['AI as Your Study Partner','How You Learn Best','ChatGPT for Hard Concepts','Custom Study Guides','AI Flashcards','Fighting Procrastination','Research with AI','Fact-Checking AI','Academic Integrity','AI Note-Taking','Summarising Textbooks','AI-Generated Quizzes','Language Learning','Maths & Science AI Tutoring','Essay Planning','Study Habit Building','Your AI Toolkit']
  },
  {
    id: 'ai-ethics', title: 'AI Ethics & Responsibility', tag: 'Advanced', icon: '⚖️',
    description: 'Explore the social implications of AI — bias, privacy, misinformation, and responsible AI futures.',
    lessons: 22, duration: '5 hrs',
    topics: ['Intro to AI Ethics','Why Ethics Matters','Algorithmic Bias','Bias in Hiring','Facial Recognition & Race','Data Privacy','How Your Data Is Used','GDPR & Rights','Surveillance Capitalism','AI & Misinformation','Deepfakes','AI in Elections','Job Displacement','The Digital Divide','AI Weapons','Environmental Cost','Transparency in AI','AI Governance','Corporate Responsibility','Ethical Frameworks','Your Role as a Citizen','Final Reflection']
  }
];

// ══════════════════════════════════════════
//  ROUTES (Auth, Courses, Quiz, Feedback, Admin)
// ══════════════════════════════════════════

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'AI Edu Hub API running 🚀', time: new Date().toISOString() });
});

app.post('/api/auth/signup', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Required fields missing.' });
  const db = readDB();
  if (db.users.find(u => u.email === email.toLowerCase())) return res.status(409).json({ error: 'Email registered.' });
  const user = {
    id: uuidv4(), name: name.trim(), email: email.toLowerCase().trim(),
    password: await bcrypt.hash(password, 10), role: 'user', createdAt: new Date().toISOString(), aiScore: null
  };
  db.users.push(user);
  writeDB(db);
  const token = jwt.sign({ id: user.id, name: user.name, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
  res.status(201).json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const db = readDB();
  const user = db.users.find(u => u.email === email.toLowerCase());
  if (!user || !(await bcrypt.compare(password, user.password))) return res.status(401).json({ error: 'Invalid credentials.' });
  const token = jwt.sign({ id: user.id, name: user.name, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  const db = readDB();
  const user = db.users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const enrollments = db.enrollments.filter(e => e.userId === user.id);
  res.json({ user, enrollments });
});

app.get('/api/courses', (req, res) => res.json({ courses: COURSES }));

app.post('/api/courses/:id/enroll', authMiddleware, (req, res) => {
  const db = readDB();
  const existing = db.enrollments.find(e => e.userId === req.user.id && e.courseId === req.params.id);
  if (existing) return res.json({ message: 'Already enrolled.', enrollment: existing });
  const enrollment = { id: uuidv4(), userId: req.user.id, courseId: req.params.id, enrolledAt: new Date().toISOString(), completedLessons: [], completed: false };
  db.enrollments.push(enrollment);
  writeDB(db);
  res.status(201).json({ enrollment });
});

app.post('/api/quiz/save', optionalAuth, (req, res) => {
  const { score, level } = req.body;
  const db = readDB();
  db.quiz_results.push({ id: uuidv4(), userId: req.user?.id || null, score, level, takenAt: new Date().toISOString() });
  if (req.user?.id) {
    const idx = db.users.findIndex(u => u.id === req.user.id);
    if (idx !== -1) db.users[idx].aiScore = level;
  }
  writeDB(db);
  res.json({ message: 'Saved' });
});

app.post('/api/feedback', async (req, res) => {
  const { name, email, message, type } = req.body;
  if (!name || !email || !message)
    return res.status(400).json({ error: 'Name, email and message are required.' });

  try {
    const db = readDB();
    db.feedback.push({
      id: uuidv4(), name: name.trim(), email: email.toLowerCase().trim(),
      message: message.trim(), type: type || 'general',
      status: 'unread', submittedAt: new Date().toISOString()
    });
    writeDB(db);

    
    await transporter.sendMail({
      from: 'jdmhashakhetri@gmail.com',
      to: 'jdmhashakhetri@gmail.com', 
      subject: `New Feedback: ${type || 'General'}`,
      text: `From: ${name} (${email})\n\nMessage: ${message}`
    });

    res.status(201).json({ message: '✅ Thank you! Your message has been received.' });
  } catch (error) {
    console.error("Mail Error:", error);
    // Still send success to user since it saved to db.json
    res.status(201).json({ message: '✅ Received (Email notification failed)' });
  }
});


// ══════════════════════════════════════════
//  ULTIMATE FRONTEND SERVE (FIXES 404)
// ══════════════════════════════════════════
app.get('*', (req, res) => {
  const rootPath = path.join(__dirname, 'index.html');
  const publicPath = path.join(__dirname, 'public', 'index.html');
  if (fs.existsSync(rootPath)) return res.sendFile(rootPath);
  if (fs.existsSync(publicPath)) return res.sendFile(publicPath);
  res.status(404).send("index.html not found. Check your file structure.");
});

// ══════════════════════════════════════════
//  START SERVER
// ══════════════════════════════════════════
async function seedAdmin() {
  const db = readDB();
  if (!db.users.find(u => u.role === 'admin')) {
    db.users.push({
      id: uuidv4(), name: 'Admin', email: 'admin@aieduhub.com',
      password: await bcrypt.hash('admin123', 10), role: 'admin', createdAt: new Date().toISOString()
    });
    writeDB(db);
  }
}

app.listen(PORT, async () => {
  await seedAdmin();
  console.log(`🚀 Server running on port ${PORT}`);
});