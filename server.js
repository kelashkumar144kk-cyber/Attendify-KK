// ================= IMPORTS =================
const express = require('express');
const mongoose = require('mongoose');
const dotenv = require('dotenv');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
dotenv.config();
const app = express();

// ================= MIDDLEWARE =================

// 🔒 Security headers (XSS, clickjacking, MIME sniffing, etc.)
app.use(helmet({
  contentSecurityPolicy: false  // disabled so inline scripts in Index.html still work
}));

// 🔒 CORS — restrict to your own domain in production
const allowedOrigins = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(',')
  : ['http://localhost:5000', 'http://localhost:3000'];

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
    cb(new Error('CORS: origin not allowed → ' + origin));
  },
  credentials: true
}));

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// 🔒 Rate limiter — login: max 10 attempts per 15 min per IP
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { message: 'Too many login attempts. Please try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false
});

// 🔒 Rate limiter — register: max 5 registrations per hour per IP
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  message: { message: 'Too many registration attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false
});

console.log("🚀 Starting Attendify Server...");

// ================= MODELS =================

// User
const UserSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  role: { type: String, enum: ['user', 'admin'], default: 'user' },
  isVerified: { type: Boolean, default: false },
  verifyToken: String,
  avatar: { type: String, default: '' }  // base64 profile photo
});
const User = mongoose.model('User', UserSchema);

// Location
const LocationSchema = new mongoose.Schema({
  name: String,
  latitude: Number,
  longitude: Number,
  radius: { type: Number, default: 50 }
});
const Location = mongoose.model('Location', LocationSchema);

// Attendance ✅ (IMPORTANT FIX)
const AttendanceSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  location: { type: mongoose.Schema.Types.ObjectId, ref: 'Location' },
  checkInTime: Date,
  checkOutTime: Date
});
const Attendance = mongoose.model('Attendance', AttendanceSchema);

// ================= HELPERS =================

// Distance formula
function haversineDistance(lat1, lon1, lat2, lon2) {
  const R = 6371000;
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a =
    Math.sin(dLat/2)**2 +
    Math.cos(lat1 * Math.PI/180) *
    Math.cos(lat2 * Math.PI/180) *
    Math.sin(dLon/2)**2;

  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  return R * c;
}
// ================= EMAIL VERIFICATION =================
const sendVerificationEmail = async (email, token) => {
  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS
    }
  });

  const baseUrl = process.env.APP_URL || 'http://localhost:5000';
  const url = `${baseUrl}/api/auth/verify/${token}`;

  await transporter.sendMail({
    to: email,
    subject: 'Verify Your Account',
    html: `<h2>Verify your account</h2>
           <a href="${url}">Click here to verify</a>`
  });
};
// ================= AUTH MIDDLEWARE =================

// Protect
const protect = async (req, res, next) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'No token provided' });

    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'attendify_dev_secret_change_in_production');
    req.user = await User.findById(decoded.id).select('-password');

    if (!req.user) return res.status(401).json({ message: 'Invalid token' });

    next();
  } catch (err) {
    res.status(401).json({ message: 'Invalid token' });
  }
};

// Admin
const isAdmin = (req, res, next) => {
  try {
    if (!req.user) {
      return res.status(401).json({ message: 'Unauthorized' });
    }

    if (req.user.role !== 'admin') {
      return res.status(403).json({ message: 'Admin only' });
    }

    next();
  } catch (err) {
    res.status(500).json({ message: 'Server error in admin check' });
  }
};
// ================= SEED DATA =================

// ================= SEED DATA (FIXED) =================

// ================= SEED DATA (FIXED - IDEMPOTENT + PRODUCTION SAFE) =================

// ================= SEED DATA (FINAL FIXED VERSION) =================

async function seedDemoData() {
  // 🔥 Skip seeding completely in production
  if (process.env.NODE_ENV === 'production') {
    console.log('🚀 Production mode: Skipping demo data seeding.');
    return;
  }

  try {
    console.log('🌱 Running idempotent demo seeding...');

    const hashedPassword = await bcrypt.hash('123456', 10);

    // ================= USERS (safe) =================
    if (!(await User.exists({ email: 'admin@demo.com' }))) {
      await User.create({
        name: 'Admin Demo',
        email: 'admin@demo.com',
        password: hashedPassword,
        role: 'admin',
        isVerified: true,
      });
      console.log('✅ Admin demo user created');
    }

    if (!(await User.exists({ email: 'user@demo.com' }))) {
      await User.create({
        name: 'User Demo',
        email: 'user@demo.com',
        password: hashedPassword,
        isVerified: true,
      });
      console.log('✅ User demo user created');
    }

    // ================= LOCATION =================
    // IMPORTANT: We NO LONGER force "Head Office - Gambat"
    // Only seed a location if **zero** locations exist in the database
    const locationCount = await Location.countDocuments();
    
    if (locationCount === 0) {
      await Location.create({
        name: 'Head Office - Gambat',
        latitude: 25.8943,
        longitude: 68.5247,
        radius: 50,
      });
      console.log('✅ Default demo location created (first time only)');
    } else {
      console.log(`✅ ${locationCount} location(s) already exist → No demo location forced`);
    }

  } catch (e) {
    console.error('❌ Seeding error:', e.message);
  }
}

// ================= DATABASE CONNECTION + SEEDING =================

mongoose.connect(process.env.MONGO_URI)
  .then(() => {
    console.log('✅ MongoDB Connected');
    seedDemoData();                    // ← Safe & idempotent seeding
  })
  .catch(err => console.error('❌ MongoDB connection error:', err.message));

// ================= ROUTES =================

// Login
app.post('/api/auth/login', loginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    // ❌ if no user
    if (!user) {
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    // 🔐 CHECK PASSWORD (MISSING IN YOUR CODE)
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(401).json({ message: 'Invalid email or password' });
    }

    // 📧 CHECK EMAIL VERIFIED
    if (!user.isVerified) {
      return res.status(401).json({ message: 'Please verify your email first' });
    }

    // 🔑 TOKEN
    const token = jwt.sign(
      { id: user._id },
      process.env.JWT_SECRET || 'attendify_dev_secret_change_in_production',
      { expiresIn: '30d' }
    );

    res.json({
      token,
      name: user.name,
      email: user.email,
      role: user.role,
      avatar: user.avatar || ''   // ← needed so profile photo appears right after login
    });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});
// Register
app.post('/api/auth/register', registerLimiter, async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Sanitize & validate inputs
    const safeName  = (name  || '').toString().trim().slice(0, 100);
    const safeEmail = (email || '').toString().trim().toLowerCase().slice(0, 200);

    if (!safeName || !safeEmail || !password) {
      return res.status(400).json({ message: 'Name, email and password are required' });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(safeEmail)) {
      return res.status(400).json({ message: 'Invalid email address' });
    }

    if (password.length < 6) {
      return res.status(400).json({ message: 'Password must be at least 6 characters' });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ email: safeEmail });
    if (existingUser) {
      return res.status(400).json({ message: 'An account with this email already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user — immediately verified, no email step
    await User.create({
      name:  safeName,
      email: safeEmail,
      password: hashedPassword,
      isVerified: true
    });

    res.json({ message: 'Account created successfully! You can now log in.' });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});
// ================= EMAIL VERIFICATION ROUTE =================

// Verify Email via token link
app.get('/api/auth/verify/:token', async (req, res) => {
  try {
    const user = await User.findOne({ verifyToken: req.params.token });

    if (!user) {
      return res.status(400).send(`
        <html><body style="font-family:sans-serif;text-align:center;padding:60px">
          <h2 style="color:#ef4444">❌ Invalid or Expired Link</h2>
          <p>This verification link is invalid or has already been used.</p>
          <a href="${process.env.APP_URL || 'http://localhost:5000'}">← Back to Attendify</a>
        </body></html>
      `);
    }

    user.isVerified = true;
    user.verifyToken = undefined; // clear the token after use
    await user.save();

    res.send(`
      <html><body style="font-family:sans-serif;text-align:center;padding:60px">
        <h2 style="color:#10b981">✅ Email Verified Successfully!</h2>
        <p>Your account is now active. You can log in to Attendify.</p>
        <a href="${process.env.APP_URL || 'http://localhost:5000'}" 
           style="display:inline-block;margin-top:20px;padding:12px 32px;background:#10b981;color:white;border-radius:999px;text-decoration:none;font-weight:600">
          → Go to Login
        </a>
      </body></html>
    `);

  } catch (err) {
    res.status(500).send(`<h3>Server Error: ${err.message}</h3>`);
  }
});

// Get Locations - Improved
app.get('/api/locations', protect, async (req, res) => {
  try {
    const locations = await Location.find().sort({ name: 1 });
    console.log(`📍 Returning ${locations.length} locations to client`);
    res.json(locations);
  } catch (err) {
    console.error('Error fetching locations:', err);
    res.status(500).json({ message: 'Failed to fetch locations' });
  }
});
// ================= ADMIN ROUTES =================

// Add Location ✅
app.post('/api/admin/location', protect, isAdmin, async (req, res) => {
  try {
    const { name, latitude, longitude, radius } = req.body;

    const loc = await Location.create({ name, latitude, longitude, radius });

    res.json(loc);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Delete Location ✅
app.delete('/api/admin/location/:id', protect, isAdmin, async (req, res) => {
  try {
    await Location.findByIdAndDelete(req.params.id);
    res.json({ message: 'Deleted' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});
// ================= ADMIN ATTENDANCE MANAGEMENT =================

// Delete by Date Range
app.delete('/api/admin/attendance', protect, isAdmin, async (req, res) => {
  try {
    const { startDate, endDate } = req.body;

    if (!startDate || !endDate) {
      return res.status(400).json({ 
        message: 'Both startDate and endDate are required (YYYY-MM-DD)' 
      });
    }

    const start = new Date(`${startDate}T00:00:00.000Z`);
    const end = new Date(`${endDate}T23:59:59.999Z`);

    if (isNaN(start.getTime()) || isNaN(end.getTime())) {
      return res.status(400).json({ message: 'Invalid date format. Use YYYY-MM-DD' });
    }

    if (start > end) {
      return res.status(400).json({ message: 'startDate must be before or equal to endDate' });
    }

    const result = await Attendance.deleteMany({
      checkInTime: { $gte: start, $lte: end }
    });

    res.json({
      success: true,
      message: 'Attendance records deleted permanently',
      deletedCount: result.deletedCount
    });

  } catch (err) {
    console.error('❌ Delete attendance error:', err);
    res.status(500).json({ message: 'Server error while deleting records' });
  }
});

// Delete Previous Month Records (UTC-safe)
app.delete('/api/admin/attendance/previous-month', protect, isAdmin, async (req, res) => {
  try {
    const now = new Date();

    let year  = now.getUTCFullYear();
    let month = now.getUTCMonth() - 1;   // 0-indexed: 0=Jan … 11=Dec

    if (month < 0) {
      month = 11;
      year -= 1;
    }

    // Use UTC boundaries so they match how MongoDB stores dates
    const startOfMonth = new Date(Date.UTC(year, month, 1, 0, 0, 0, 0));
    const endOfMonth   = new Date(Date.UTC(year, month + 1, 0, 23, 59, 59, 999));

    const monthName = startOfMonth.toLocaleString('default', { month: 'long' });

    console.log(`🗑️  Deleting attendance for ${monthName} ${year}: ${startOfMonth.toISOString()} → ${endOfMonth.toISOString()}`);

    const result = await Attendance.deleteMany({
      checkInTime: {
        $gte: startOfMonth,
        $lte: endOfMonth
      }
    });

    res.json({
      success: true,
      deletedCount: result.deletedCount,
      month: monthName,
      year: year,
      message: result.deletedCount > 0
        ? `Deleted ${result.deletedCount} attendance record(s) from ${monthName} ${year}`
        : `No attendance records found for ${monthName} ${year}`
    });

  } catch (err) {
    console.error('❌ Delete previous month error:', err);
    res.status(500).json({ message: 'Server error while deleting previous month records' });
  }
});

// Optional: Delete old records
app.delete('/api/admin/attendance/old', protect, isAdmin, async (req, res) => {
  try {
    const { days } = req.body;

    if (!days || typeof days !== 'number' || days < 1) {
      return res.status(400).json({ message: 'days must be a positive number' });
    }

    const cutoffDate = new Date();
    cutoffDate.setDate(cutoffDate.getDate() - days);

    const result = await Attendance.deleteMany({
      checkInTime: { $lt: cutoffDate }
    });

    res.json({
      success: true,
      message: `Permanently deleted all attendance older than ${days} days`,
      deletedCount: result.deletedCount
    });
  } catch (err) {
    console.error('❌ Delete old attendance error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ================= ATTENDANCE =================

// Check-in
app.post('/api/attendance/checkin', protect, async (req, res) => {
  const { locationId, latitude, longitude } = req.body;

  const loc = await Location.findById(locationId);
  if (!loc) return res.status(404).json({ message: 'Location not found' });

  const distance = haversineDistance(latitude, longitude, loc.latitude, loc.longitude);

  if (distance > loc.radius) {
    return res.status(400).json({ message: `Out of range (${Math.round(distance)}m)` });
  }

  const attendance = await Attendance.create({
    user: req.user._id,
    location: locationId,
    checkInTime: new Date()
  });

  res.json(attendance);
});
// Check-out ✅
app.post('/api/attendance/checkout', protect, async (req, res) => {
  try {
    const { locationId } = req.body;

    // Find latest check-in without checkout
    const record = await Attendance.findOne({
      user: req.user._id,
      location: locationId,
      checkOutTime: null
    }).sort({ checkInTime: -1 });

    if (!record) {
      return res.status(400).json({ message: 'No active check-in found' });
    }

    record.checkOutTime = new Date();
    await record.save();

    res.json({ message: '✅ Checked out successfully!' });

  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// ================= ADMIN LOGS =================
app.get('/api/admin/logs', protect, isAdmin, async (req, res) => {
  try {
    const logs = await Attendance.find()
      .populate('user')        // 👈 IMPORTANT (not only name)
      .populate('location')
      .sort({ checkInTime: -1 });

    res.json(logs);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// History
app.get('/api/attendance/history', protect, async (req, res) => {
  const records = await Attendance.find({ user: req.user._id })
    .populate('location', 'name')
    .sort({ checkInTime: -1 });

  res.json(records);
});

// ================= PROFILE ROUTES =================

// GET current user profile
app.get('/api/auth/me', protect, async (req, res) => {
  try {
    const user = await User.findById(req.user._id).select('-password -verifyToken');
    res.json(user);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// PUT update name / email / password
app.put('/api/auth/profile', protect, async (req, res) => {
  try {
    const { name, email, currentPassword, newPassword } = req.body;
    const user = await User.findById(req.user._id);

    if (!user) return res.status(404).json({ message: 'User not found' });

    // Update name
    if (name && name.trim()) user.name = name.trim();

    // Update email — check it's not taken by another user
    if (email && email.trim() && email !== user.email) {
      const taken = await User.findOne({ email: email.trim(), _id: { $ne: user._id } });
      if (taken) return res.status(400).json({ message: 'Email already in use' });
      user.email = email.trim();
    }

    // Update password — only if both fields provided
    if (newPassword) {
      if (!currentPassword) {
        return res.status(400).json({ message: 'Current password required to set a new one' });
      }
      const isMatch = await bcrypt.compare(currentPassword, user.password);
      if (!isMatch) return res.status(400).json({ message: 'Current password is incorrect' });
      if (newPassword.length < 6) return res.status(400).json({ message: 'New password must be at least 6 characters' });
      user.password = await bcrypt.hash(newPassword, 10);
    }

    await user.save();

    res.json({
      message: 'Profile updated successfully',
      name: user.name,
      email: user.email,
      role: user.role,
      avatar: user.avatar
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// PUT upload / update avatar (base64)
app.put('/api/auth/avatar', protect, async (req, res) => {
  try {
    const { avatar } = req.body;
    if (!avatar) return res.status(400).json({ message: 'No image provided' });

    // Limit to ~2MB base64
    if (avatar.length > 2 * 1024 * 1024 * 1.37) {
      return res.status(400).json({ message: 'Image too large. Please use an image under 2MB.' });
    }

    await User.findByIdAndUpdate(req.user._id, { avatar });
    res.json({ message: 'Avatar updated', avatar });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// ================= GLOBAL ERROR HANDLER =================
// Catches payload-too-large and any other express errors → always returns JSON
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ message: 'Request too large. Image must be under 10MB.' });
  }
  console.error('Server error:', err.message);
  res.status(err.status || 500).json({ message: err.message || 'Internal server error' });
});
// ================= CATCH ALL ROUTE (For Single Page HTML) =================
// Ye sab requests ke liye Index.html serve karega (frontend SPA ke liye)
app.get('/*splat', (req, res) => {
    res.sendFile(path.join(__dirname, 'Index.html'));
});
// ================= START SERVER =================

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});