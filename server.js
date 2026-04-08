import express from 'express';
import mongoose from 'mongoose';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = 'your_super_secret_key_cems'; // In real app, use .env

// ==========================================
// 1. MONGODB CONNECTION
// ==========================================
const mongoURI = 'mongodb+srv://SafJay_db:SAFJAY_DB@safjay.itmhscz.mongodb.net/';
mongoose.connect(mongoURI)
  .then(() => console.log('🟢 MongoDB Connected Successfully!'))
  .catch(err => console.error('🔴 MongoDB Connection Error:', err));

// ==========================================
// 2. SCHEMAS & MODELS
// ==========================================
const UserSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['student', 'admin', 'superadmin'], required: true },
  department: String,
  email: String
});

const EventSchema = new mongoose.Schema({
  title: { type: String, required: true },
  description: String,
  department: { type: String, required: true },
  date: { type: Date, required: true },
  capacity: { type: Number, required: true },
  location: { type: String, required: true },
  registrations: { type: Number, default: 0 },
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }
});

const RegistrationSchema = new mongoose.Schema({
  studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  eventId: { type: mongoose.Schema.Types.ObjectId, ref: 'Event', required: true },
  registeredAt: { type: Date, default: Date.now },
  details: {
    name: String,
    email: String,
    roll: String,
    phone: String,
    year: String
  }
});

const User = mongoose.model('User', UserSchema);
const Event = mongoose.model('Event', EventSchema);
const Registration = mongoose.model('Registration', RegistrationSchema);

// ==========================================
// 3. MIDDLEWARE FOR AUTH
// ==========================================
const authenticate = (req, res, next) => {
  const token = req.header('Authorization')?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Access Denied' });

  try {
    const verified = jwt.verify(token, JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    res.status(400).json({ message: 'Invalid Token' });
  }
};

// ==========================================
// 4. API ROUTES
// ==========================================

// --- Auth Routes ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, role, department, email } = req.body;
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const newUser = new User({ username, password: hashedPassword, role, department, email });
    await newUser.save();
    res.status(201).json({ message: 'User registered successfully!' });
  } catch (err) {
    res.status(500).json({ message: 'Registration failed', error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password, role } = req.body;
    const user = await User.findOne({ username, role });

    if (!user) return res.status(400).json({ message: 'User not found or incorrect role' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ message: 'Invalid password' });

    const token = jwt.sign({ id: user._id, role: user.role, username: user.username }, JWT_SECRET);
    res.json({ token, role: user.role, username: user.username });
  } catch (err) {
    res.status(500).json({ message: 'Login failed', error: err.message });
  }
});

// --- Event Routes ---
// Get all events (For Students & SuperAdmin)
app.get('/api/events', async (req, res) => {
  try {
    const events = await Event.find().sort({ date: 1 });
    res.json(events);
  } catch (err) {
    res.status(500).json({ message: 'Error fetching events' });
  }
});

// Get events by department (For Dept Admin)
app.get('/api/events/dept/:department', async (req, res) => {
  try {
    const events = await Event.find({ department: req.params.department }).sort({ date: -1 });
    res.json(events);
  } catch (err) {
    res.status(500).json({ message: 'Error fetching department events' });
  }
});

// Create Event
app.post('/api/events', authenticate, async (req, res) => {
  try {
    if (req.user.role === 'student') return res.status(403).json({ message: 'Not authorized' });
    
    const newEvent = new Event({ ...req.body, createdBy: req.user.id });
    await newEvent.save();
    res.status(201).json({ message: 'Event created', event: newEvent });
  } catch (err) {
    res.status(500).json({ message: 'Error creating event', error: err.message });
  }
});

// Update Event
app.put('/api/events/:id', authenticate, async (req, res) => {
  try {
    if (req.user.role === 'student') return res.status(403).json({ message: 'Not authorized' });

    const updatedEvent = await Event.findByIdAndUpdate(req.params.id, req.body, { new: true });
    res.json({ message: 'Event updated', event: updatedEvent });
  } catch (err) {
    res.status(500).json({ message: 'Error updating event' });
  }
});

// Delete Event
app.delete('/api/events/:id', authenticate, async (req, res) => {
  try {
    if (req.user.role === 'student') return res.status(403).json({ message: 'Not authorized' });

    await Event.findByIdAndDelete(req.params.id);
    await Registration.deleteMany({ eventId: req.params.id }); // Also delete related registrations
    res.json({ message: 'Event deleted' });
  } catch (err) {
    res.status(500).json({ message: 'Error deleting event' });
  }
});

// --- Registration Routes ---
// Register for an event (Student)
app.post('/api/registrations', authenticate, async (req, res) => {
  try {
    const { eventId, details } = req.body;
    const studentId = req.user.id;

    // Check if already registered
    const existing = await Registration.findOne({ studentId, eventId });
    if (existing) return res.status(400).json({ message: 'Already registered' });

    const event = await Event.findById(eventId);
    if (event.registrations >= event.capacity) return res.status(400).json({ message: 'Event is full' });

    const newReg = new Registration({ studentId, eventId, details });
    await newReg.save();

    // Increment registration count
    await Event.findByIdAndUpdate(eventId, { $inc: { registrations: 1 } });

    res.status(201).json({ message: 'Successfully registered!' });
  } catch (err) {
    res.status(500).json({ message: 'Registration failed', error: err.message });
  }
});

// Get user's registrations
app.get('/api/registrations/my', authenticate, async (req, res) => {
  try {
    const regs = await Registration.find({ studentId: req.user.id }).populate('eventId');
    res.json(regs);
  } catch (err) {
    res.status(500).json({ message: 'Error fetching registrations' });
  }
});

// Remove registration (Student unregister)
app.delete('/api/registrations/:eventId', authenticate, async (req, res) => {
  try {
    const studentId = req.user.id;
    const eventId = req.params.eventId;

    const reg = await Registration.findOneAndDelete({ studentId, eventId });
    if(reg) {
       await Event.findByIdAndUpdate(eventId, { $inc: { registrations: -1 } });
    }
    
    res.json({ message: 'Unregistered successfully' });
  } catch (err) {
    res.status(500).json({ message: 'Error unregistering' });
  }
});

// ==========================================
// 5. START SERVER
// ==========================================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});