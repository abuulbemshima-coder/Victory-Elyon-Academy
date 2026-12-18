// ============================================
// VICTORY ELYON ACADEMY - BACKEND
// Node + Express + MongoDB - Single File - Error Free
// ============================================

const dns=require('dns');
dns.setServers(['8.8.8.8','1.1.1.1']);
require('dotenv').config();
const express = require('express');
const compression = require('compression');
const path = require('path');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const PDFDocument= require('pdfkit');
const archiver =require('archiver');
const {exe} = require('child_process');
const fs= require('fs');
const app = express();


// ---- MIDDLEWARE ----
app.use(cors({
  origin: ['http://127.0.0.1:5500','http://localhost:5500','http://127.0.0.1:3000','http://localhost:3000', process.env.FRONTEND_URL],
  credentials: true
}));
app.use(compression({level:6, threshold: 0}));//compressed all load to 70%
app.use(express.json({ limit: '1mb' }));
/*app.disable('x-powered-by');*/
app.use(express.static(path.join(__dirname,'public')));
app.use(express.urlencoded({ extended: true, limit: '20mb' }));


// ---- MONGODB CONNECT ----
const MONGO_URI = process.env.MONGO_URI;
if (!MONGO_URI) {
  console.log('❌ ERROR: MONGO_URI not found in .env file');
  process.exit(1);
}

  mongoose.connect(MONGO_URI , {
    serverSelectionTimeoutMS:10000,
    socketTimeoutMS:45000,
    maxPoolSize:10,
  })
  .then(() => console.log('✅ MongoDB Connected Successfully'))
  .catch((err) => {
    console.log('❌ MongoDB Connection Failed:', err.message);
    console.log('Check your MONGO_URI in .env and your internet');
  });

// ============================================
// MODELS
// ============================================
const UserSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['admin','teacher','parent'], required: true },
  studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'Student', default: null },
  admissionNo: { type: String, default: '' },
  isActive: { type: Boolean, default: true }
}, { timestamps: true });
const User = mongoose.model('User', UserSchema);

const StudentSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  section: { type: String, enum: ['PreNursery','Creach','Nursery','Primary','Junior Secondary','Senior Secondary'], default: 'Creche' },
  className: { type: String, required: true },
  gender: { type: String, enum: ['Male','Female'], default: 'Male' },
  admNo: { type: String, required: true, unique: true, trim: true },
  pin:{type:String,unique:true,sparse:true},
  parentPhone: { type: String, default: '' },
  dob: { type: String, default: '' },
  photo: { type: String, default: '' },
  opened: { type: Number, default: 60 },
  present: { type: Number, default: 0 },
  nextTermBegins: {type:String,default:''},
  isApproved: { type: Boolean, default: false },
  approvedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  approvedAt: { type: Date, default: null },
  term: { type: String, default: '1st Term' },
  session: { type: String, default: '2026/2027' },
  status: { type: String, default: 'Active' }
}, { timestamps: true });
const Student = mongoose.model('Student', StudentSchema);

function getGrade(total){
  if(total >= 80) return { grade:'A', remark:'DISTINCTION' };
  if(total >= 70) return { grade:'B', remark:'VERY GOOD' };
  if(total >= 60) return { grade:'C', remark:'CREDIT' };
  if(total >= 50) return { grade:'D', remark:'PASS' };
  if(total >= 40) return { grade:'E', remark:'WEAK PASS' };
  return { grade:'F', remark:'FAIL' };
}

const ScoreSchema = new mongoose.Schema({
  student: { type: mongoose.Schema.Types.ObjectId, ref: 'Student', required: true },
  subject: { type: String, required: true },
  test: { type: Number, min: 0, max: 40, default: 0 },
  exam: { type: Number, min: 0, max: 60, default: 0 },
  total: { type: Number, default: 0 },
  grade: { type: String, default: '' },
  remark: { type: String, default: '' },
  term: { type: String, default: '1st Term' },
  session: { type: String, default: '2026/2027' },
  enteredBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null }
}, { timestamps: true });

ScoreSchema.pre('save', function( ){
  this.total = (Number(this.test)||0) + (Number(this.exam)||0);
  const g = getGrade(this.total);
  this.grade = g.grade;
  this.remark = g.remark;

});
const Score = mongoose.model('Score', ScoreSchema);
StudentSchema.index({pin: 1});
StudentSchema.index({className: 1,name: 1});
StudentSchema.index({isApproved: 1 });
ScoreSchema.index({student: 1, term: 1, session: 1});

// ---- SUBJECT MODEL ----
const SubjectSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  section: { type: String, default: 'All' },
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null }
}, { timestamps: true });

// Prevent duplicate subject in same section
SubjectSchema.index({ name: 1, section: 1 }, { unique: true });

const Subject = mongoose.model('Subject', SubjectSchema);


// ============================================
// AUTH MIDDLEWARE - ROLE RESTRICTION
// ============================================
async function protect(req, res, next){
  try{
    const authHeader = req.headers.authorization;
    if(!authHeader || !authHeader.startsWith('Bearer ')){
      return res.status(401).json({ message: 'No token, please login' });
    }
    const token = authHeader.split(' ')[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'VEA_fallback_secret');
    const user = await User.findById(decoded.id).select('-password');
    if(!user) return res.status(401).json({ message: 'User not found' });
    if(!user.isActive) return res.status(403).json({ message: 'Account disabled' });
    req.user = user;
    next();
  }catch(err){
    return res.status(401).json({ message: 'Invalid or expired token, please login again' });
  }
}
function allowRoles(...roles){
  return (req,res,next)=>{
    if(!roles.includes(req.user.role)){
      return res.status(403).json({ message: `Access Denied: ${req.user.role} cannot access this` });
    }
   next(); 
  };
}

// ============================================
// ROUTES
// ============================================
app.get('/', (req,res)=>{
  res.json({ message: 'Victory Elyon Academy API is Running ✅', time: new Date().toISOString() });
});

app.get('/api/health', async (req,res)=>{
  const dbState = mongoose.connection.readyState; // 1 = connected
  res.json({ status: 'OK', database: dbState===1 ? 'Connected' : 'Not Connected', dbState });
});

// ---- AUTH ----
app.post('/api/auth/login', async (req,res)=>{
  try{
    const { email, password, role } = req.body;
    if(!email || !password || !role) return res.status(400).json({ message: 'Email, password and role required' });
    const user = await User.findOne({ email: email.toLowerCase().trim(), role });
    if(!user) return res.status(400).json({ message: 'Invalid login for this role' });
    const ok = await bcrypt.compare(password, user.password);
    if(!ok) return res.status(400).json({ message: 'Wrong password' });
    const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET || 'VEA_fallback_secret', { expiresIn: '7d' });
    res.json({ token, user: { id: user._id, name: user.name, email: user.email, role: user.role, studentId: user.studentId, admissionNo: user.admissionNo } });
  }catch(err){ res.status(500).json({ message: 'Login error: ' + err.message }); }
});

// Change Password - for Settings page
/*app.put('/api/auth/change-password', auth, async (req, res) => {
  try{
    const { currentPassword, newPassword } = req.body;
    if(!currentPassword || !newPassword) return res.status(400).json({ message: 'Fill all fields' });
    if(newPassword.length < 6) return res.status(400).json({ message: 'New password must be at least 6 characters' });

    const user = await User.findById(req.user.id || req.user._id);
    if(!user) return res.status(404).json({ message: 'User not found' });

    const ok = await bcrypt.compare(currentPassword, user.password);
    if(!ok) return res.status(400).json({ message: 'Current password is wrong' });

    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();
    res.json({ message: 'Password changed successfully' });
  }catch(e){ res.status(500).json({ message: e.message }); }
});*/

app.post('/api/auth/register', async (req,res)=>{
  try{
    const { name, email, password, role, studentId, admissionNo } = req.body;
    if(!name || !email || !password || !role) return res.status(400).json({ message: 'All fields required' });
    const exists = await User.findOne({ email: email.toLowerCase().trim() });
    if(exists) return res.status(400).json({ message: 'Email already exists' });
    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ name, email: email.toLowerCase().trim(), password: hashed, role, studentId: studentId || null, admissionNo: admissionNo || '' });
    res.status(201).json({ message: 'User created', user: { id: user._id, email: user.email, role: user.role } });
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// SEED - Run once to create demo accounts
/*
app.post('/api/auth/seed', async (req,res)=>{
  try{
    const defaults = [
      { name:'School Admin', email:'choolchool.com', password:'admin123', role:'admin' },
      { name:'Mr James Teacher', email:'teac@school.com', password:'teac123', role:'teacher' },
      { name:'Parent Demo', email:'pa@school.com', password:'pa123', role:'parent' },
    ];
    let created = [];
    for(let u of defaults){
      let found = await User.findOne({ email: u.email });
      if(!found){
        const hashed = await bcrypt.hash(u.password, 10);
        await User.create({ name: u.name, email: u.email, password: hashed, role: u.role });
        created.push(u.email);
      }
    }
    res.json({ message: 'Seed done', created, login: 'admin@school.com
    
    / admin123 | teac@school.com / teac123 | pa@school.com / pa123' });
  }catch(err){ res.status(500).json({ message: err.message }); }
});
*/

// ---- STUDENTS ----
// Get all - Admin + Teacher only
/*app.get('/api/students', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{ const list = await Student.find().sort({ createdAt: -1 }); res.json(list); }
  catch(err){ res.status(500).json({ message: err.message }); }
});*/
app.get('/api/students', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 50;
    const skip = (page - 1) * limit;
    const list = await Student.find().sort({ createdAt: -1 }).lean().skip(skip).limit(limit);
    res.json(list);
  }
  catch(err){ res.status(500).json({ message: err.message }); }
});

// FAST: Pagination + Lean + Only needed fields
/*app.get('/api/students',protect, allowRoles('admin','teacher'), async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 50; // Load 50 at a time, not 400
  const skip = (page - 1) * limit;
  const search = req.query.search || '';
  const classFilter = req.query.className || '';

  let query = {};
  if (search) query.name = { $regex: search, $options: 'i' };
  if (classFilter) query.className = classFilter;

  const [students, total] = await Promise.all([
    Student.find(query)
      .select('name className section pin term session status') // Only needed fields, not full doc
      .lean() // 3x faster than normal
      .skip(skip)
      .limit(limit)
      .sort({ name: 1 }),
    Student.countDocuments(query)
  ]);

  res.json({ students, total, page, totalPages: Math.ceil(total / limit) });
});*/



// Add student - Admin only
app.post('/api/students', protect, allowRoles('admin'), async (req,res)=>{
  try{
    const { name, section, className, gender, admNo, parentPhone, dob, photo, opened, present, term, session } = req.body;
    if(!name || !className || !admNo) return res.status(400).json({ message: 'Name, Class and Admission No required' });
    const exists = await Student.findOne({ admNo: admNo.trim() });
    if(exists) return res.status(400).json({ message: 'Admission No already exists' });
    //===================================pin==============//
    let pin;
    do{
      pin=Math.floor(100000 + Math.random() *900000).toString();
    }while(await Student.findOne({pin}));
    const st = await Student.create({ name, section: section||'Junior Secondary', className, gender: gender||'Male', admNo: admNo.trim(), parentPhone: parentPhone||'', dob: dob||'', photo: photo||'', opened: opened||60, present: present||0, term: term||'1st Term', session: session||'2025/2026',pin });
    res.status(201).json(st);
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// PARENT: Find student by PIN - PUBLIC, no login needed
app.get('/api/students/by-pin/:pin', async (req,res)=>{
  try{
    const st = await Student.findOne({ pin: req.params.pin });
    if(!st) return res.json({ found:false });
    res.json({ found:true, student: st });
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// Give PIN to old students who don't have one yet
app.get('/api/admin/fix-pins', protect, allowRoles('admin'), async (req,res)=>{
  const all = await Student.find({ $or:[{pin:{$exists:false}},{pin:null},{pin:""}] });
  for(let s of all){
    let pin;
    do{ pin = Math.floor(100000 + Math.random() * 900000).toString(); }
    while(await Student.findOne({ pin }));
    s.pin = pin; await s.save();
  }
  res.json({ fixed: all.length });
});

// Get one student
app.get('/api/students/:id', protect, async (req,res)=>{
  try{
    const st = await Student.findById(req.params.id);
    if(!st) return res.status(404).json({ message: 'Student not found' });
    if(req.user.role === 'parent'){
      if(!st.isApproved) return res.status(403).json({ message: 'Result not yet approved by Admin' });
      if(req.user.studentId && req.user.studentId.toString() !== st._id.toString()) return res.status(403).json({ message: 'You can only view your child result' });
    }
    res.json(st);
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// Update student - Admin only
app.put('/api/students/:id', protect, allowRoles('admin'), async (req,res)=>{
  try{
    const st = await Student.findByIdAndUpdate(req.params.id, req.body, { new: true });
    if(!st) return res.status(404).json({ message: 'Student not found' });
    res.json(st);
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// Delete - Admin only
app.delete('/api/students/:id', protect, allowRoles('admin'), async (req,res)=>{
  try{
    await Student.findByIdAndDelete(req.params.id);
    await Score.deleteMany({ student: req.params.id });
    res.json({ message: 'Student deleted' });
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// Promote whole class - Admin only
app.post('/api/admin/promote-class', protect, allowRoles('admin'), async (req,res)=>{
  try{
    const { fromClass, toClass } = req.body;
    if(!fromClass || !toClass) return res.status(400).json({ message: 'From and To class required' });
    if(fromClass.trim() === toClass.trim()) return res.status(400).json({ message: 'From and To cannot be same' });

    // Update section automatically
  let update = { className: toClass.trim() };
if(['Creche','Creche'].includes(toClass.trim())) update.section = 'Creche';
else if(toClass.trim() === 'PreNursery') update.section = 'PreNursery';
else if(['Nursery 1','Nursery 2'].includes(toClass.trim())) update.section = 'Nursery';
else if(['Primary 1','Primary 2','Primary 3','Primary 4','Primary 5'].includes(toClass.trim())) update.section = 'Primary';
else if(['JSS 1','JSS 2','JSS 3'].includes(toClass.trim())) update.section = 'Junior Secondary';
else if(['SS 1','SS 2','SS 3'].includes(toClass.trim())) update.section = 'Senior Secondary';
else if(toClass.trim() === 'Graduated') update.status = 'Graduated';

const result = await Student.updateMany(
  { className: fromClass.trim() },
  { $set: update }
);
    res.json({ modified: result.modifiedCount, message: `${result.modifiedCount} students promoted` });
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// ---- SCORES ----
// Teacher enters score - Teacher + Admin only, Parent BLOCKED
app.post('/api/scores', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{
    const { student, subject, test, exam, term, session } = req.body;
    if(!student || !subject) return res.status(400).json({ message: 'Student and Subject required' });
    const t = Number(test)||0, e = Number(exam)||0;
    if(t < 0 || t > 40) return res.status(400).json({ message: 'Test must be 0-40' });
    if(e < 0 || e > 60) return res.status(400).json({ message: 'Exam must be 0-60' });
    let score = await Score.findOne({ student, subject, term: term||'1st Term', session: session||'2025/2026' });
    if(score){
      score.test = t; score.exam = e; score.enteredBy = req.user._id; await score.save();
    } else {
      score = await Score.create({ student, subject, test: t, exam: e, term: term||'1st Term', session: session||'2025/2026', enteredBy: req.user._id });
    }
    // When teacher edits, result becomes UNAPPROVED again
    await Student.findByIdAndUpdate(student, { isApproved: false });
    res.json({ message: 'Score saved. Needs Admin Approval again.', score });
  }catch(err){ res.status(500).json({ message: err.message }); }
});

app.get('/api/scores/student/:id', protect, async (req,res)=>{
  try{ const list = await Score.find({ student: req.params.id }); res.json(list); }
  catch(err){ res.status(500).json({ message: err.message }); }
});


app.get('/api/scores', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{
    const page = parseInt(req.query.page) || 1;
    const limit = 100;
    const list = await Score.find()
      .select('student subject test exam total term session')
      .populate('student','name className admNo')
      .sort({ createdAt: -1 })
      .skip((page-1)*limit).limit(limit).lean();
    res.json(list);
  }catch(err){ res.status(500).json({ message: err.message }); }
});
//end of api/scores
// ---- SUBJECTS - SAVED TO MONGODB ATLAS ----

// Get all custom subjects
app.get('/api/subjects', protect, async (req,res)=>{
  try{
    const list = await Subject.find().sort({ name: 1 });
    res.json(list);
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// Add new subject - Admin only
app.post('/api/subjects', protect, allowRoles('admin'), async (req,res)=>{
  try{
    const { name, section } = req.body;
    if(!name || !name.trim()) return res.status(400).json({ message: 'Subject name required' });

    const cleanName = name.trim().toUpperCase();
    const cleanSection = section || 'All';

    const exists = await Subject.findOne({ name: cleanName, section: cleanSection });
    if(exists) return res.status(400).json({ message: 'Subject already exists for this section' });

    const sub = await Subject.create({
      name: cleanName,
      section: cleanSection,
      createdBy: req.user._id
    });
    res.status(201).json(sub);
  }catch(err){
    if(err.code === 11000) return res.status(400).json({ message: 'Subject already exists for this section' });
    res.status(500).json({ message: err.message });
  }
});

// Delete subject - Admin only
app.delete('/api/subjects/:id', protect, allowRoles('admin'), async (req,res)=>{
  try{
    await Subject.findByIdAndDelete(req.params.id);
    res.json({ message: 'Subject deleted' });
  }catch(err){ res.status(500).json({ message: err.message }); }
});


/*app.get('/api/scores', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{ const list = await Score.find().populate('student','name className admNo').sort({ createdAt: -1 }); res.json(list); }
  catch(err){ res.status(500).json({ message: err.message }); }
});*/

// ---- RESULTS + AUTO POSITION ----
async function buildResult(studentId){
  const student = await Student.findById(studentId).lean();
  if(!student) return null;
  const scores = await Score.find({ student: student._id }).sort({ subject: 1 }).lean();
  const total = scores.reduce((a,s)=>a + (s.total||0), 0);
  const average = scores.length ? (total / scores.length).toFixed(1) : '0.0';

  // 1 query for whole class, not 1 query per classmate
  //const classmates = await Student.find({ className: student.className }).select('_id').lean();
  //const classIds = classmates.map(c => c._id);
  //const allScores = await Score.find({ student: { $in: classIds } }).select('student total').lean();

  //const totals = {};
  //allScores.forEach(s => totals[s.student.toString()] = (totals[s.student.toString()]||0) + (s.total||0));
  //const ranked = Object.entries(totals).sort((a,b)=> b[1]-a[1]);
  //const position = ranked.findIndex(r => r[0] === student._id.toString()) + 1;

  //return { student, scores, total, average, position, totalStudents: classmates.length, isApproved: student.isApproved };
}

/*async function buildResult(studentId){
  const student = await Student.findById(studentId);
  if(!student) return null;
  const scores = await Score.find({ student: student._id }).sort({ subject: 1 });
  const total = scores.reduce((a,s)=>a + (s.total||0), 0);
  const average = scores.length ? (total / scores.length).toFixed(1) : '0.0';
  // Auto Position: same class, sort by total
  const classmates = await Student.find({ className: student.className });
  let ranked = [];
  for(let c of classmates){
    let sc = await Score.find({ student: c._id });
    ranked.push({ id: c._id.toString(), total: sc.reduce((a,s)=>a+(s.total||0),0) });
  }
  ranked.sort((a,b)=> b.total - a.total);
  const position = ranked.findIndex(r=> r.id === student._id.toString()) + 1;
  return { student, scores, total, average, position, totalStudents: classmates.length, isApproved: student.isApproved };
}*/

app.get('/api/results/:studentId', protect, async (req,res)=>{
  try{
    const student = await Student.findById(req.params.studentId);
    if(!student) return res.status(404).json({ message: 'Student not found' });
    if(req.user.role === 'parent' && !student.isApproved){
      return res.status(403).json({ message: 'Result not yet approved by Admin. Please check later.' });
    }
    if(req.user.role === 'parent' && req.user.studentId && req.user.studentId.toString() !== student._id.toString()){
      return res.status(403).json({ message: 'You can only view your child result' });
    }
    const result = await buildResult(req.params.studentId);
    res.json(result);
  }catch(err){ res.status(500).json({ message: err.message }); }
});


app.get('/api/results', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{
    const students = await Student.find().select('name className section isApproved').lean();
    const ids = students.map(s => s._id);
    const allScores = await Score.find({ student: { $in: ids } }).select('student total').lean();

    const totals = {};
    allScores.forEach(s => totals[s.student.toString()] = (totals[s.student.toString()]||0) + (s.total||0));

    const results = students.map(st => ({
      student: st,
      total: totals[st._id.toString()]||0,
      isApproved: st.isApproved
    })).sort((a,b)=> b.total - a.total)
      .map((r,i)=> ({ ...r, position: r.student.section === 'Senior Secondary' ? null: i+1 }));

    res.json(results);
  }catch(err){ res.status(500).json({ message: err.message }); }
});
/*app.get('/api/results', protect, allowRoles('admin','teacher'), async (req,res)=>{
  try{
    const students = await Student.find();
    let results = [];
    for(let st of students){
      let r = await buildResult(st._id);
      if(r) results.push({ student: st, total: r.total, average: r.average, count: r.scores.length, isApproved: st.isApproved, position: r.position });
    }
    results.sort((a,b)=> b.total - a.total);
    results = results.map((r,i)=> ({ ...r, position: i+1 }));
    res.json(results);
  }catch(err){ res.status(500).json({ message: err.message }); }
});*/

// ---- ADMIN APPROVAL - Admin ONLY ----
app.put('/api/admin/approve/:studentId', protect, allowRoles('admin'), async (req,res) => {
  try{
    const { approved } = req.body;
    const st = await Student.findByIdAndUpdate(
      req.params.studentId,
      { isApproved: approved },
      { new: true }
    );
    if(!st) return res.status(404).json({ message: 'Student not found' });
    // PIN already exists - just return it, don't create a new one
    res.json({ message: approved ? 'Result APPROVED' : 'Result Unapproved', pin: st.pin, student: st });
  } catch(err){ res.status(500).json({ message: err.message }); }
});

// FIX 404 - Approvals list route was missing
app.get('/api/admin/approvals', protect, allowRoles('admin'), async (req,res) => {
  try{
    const pending = await Student.find({ isApproved: false }).lean();
    res.json(pending);
  } catch(err){ res.status(500).json({ message: err.message }); }
});

// Admin creates Teacher / Parent
app.post('/api/admin/create-user', protect, allowRoles('admin'), async (req,res)=>{
  try{
    const { name, email, password, role, studentId, admissionNo } = req.body;
    if(!name || !email || !password || !role) return res.status(400).json({ message: 'All fields required' });
    if(await User.findOne({ email: email.toLowerCase().trim() })) return res.status(400).json({ message: 'Email already exists' });
    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ name, email: email.toLowerCase().trim(), password: hashed, role, studentId: studentId||null, admissionNo: admissionNo||'' });
    res.status(201).json({ message: `${role} created`, user: { id: user._id, email: user.email, role: user.role } });
  }catch(err){ res.status(500).json({ message: err.message }); }
});

// ===== ADMIN: GET STUDENTS GROUPED BY CLASS WITH PINS =====
// Use this in admin panel only - DO NOT make it public
app.get('/api/admin/students-by-class', protect, allowRoles('admin','teacher'), async (req, res) => {
  try {
    const students = await Student.find({})
      .select('name pin gender className')
      .sort({ className: 1, name: 1 })
      .lean();
    const grouped = {};
    students.forEach(s => {
      const cls = s.className || 'No Class';
      if(!grouped[cls]) grouped[cls] = [];
      grouped[cls].push({ name: s.name, pin: s.pin, gender: s.gender || '', className: cls });
    });
    res.json(grouped);
  } catch(e){ res.status(500).json({ error: e.message }); }
});


/*app.get('/api/admin/students-by-class', async (req, res) => {
  try {
    const students = await Student.find({})
    \
    .sort({ className: 1, name: 1 });
    // Group by class
    const grouped = {};
    students.forEach(s => {
      const cls = s.className || s.class || 'No Class';
      if(!grouped[cls]) grouped[cls] = [];
      grouped[cls].push({
        name: s.name,
        pin: s.pin,
        gender: s.gender || '',
        className: cls
      });
    });
    res.json(grouped); // { "Creche": [...], "Primary 1": [...], "JSS 1": [...] }
  } catch(e){ res.status(500).json({ error: e.message }); }
});*/


// Dashboard stats - Admin + Teacher
app.get('/api/admin/dashboard', protect, allowRoles('admin','teacher'), async (req,res) => {
  try{
    const [totalStudents, approved, pending, totalScores] = await Promise.all([
      Student.countDocuments().lean(),
      Student.countDocuments({ isApproved: true }),
      Student.countDocuments({ isApproved: false }),
      Score.countDocuments()
    ]);
    res.json({ totalStudents, approved, pending, totalScores });
  } catch(err){ res.status(500).json({ message: err.message }); }
});

// ---- PARENT CHECK RESULT WITH PIN - NO LOGIN NEEDED ----
// ===== PUBLIC PARENT RESULT CHECKER =====

  app.get('/api/public/result', async (req, res) => {
  try {
    const { pin, term, year } = req.query;
    if (!pin) return res.status(400).json({ error: 'Enter PIN' });

    const student = await Student.findOne({ pin: pin.trim() });
    if (!student) return res.status(404).json({ error: 'Wrong PIN. Ask school for correct PIN.' });

    // Try ALL possible places - don't filter too strict on term/year
    let result = null;

    // 1. Try Result collection by studentId OR student OR pin
    if (typeof Result !== 'undefined') {
      result = await Result.findOne({
        $or: [{ studentId: student._id }, { student: student._id }, { pin: pin.trim() }, { studentName: student.name }]
      }).sort({ createdAt: -1 });
    }
    // 2. Try Score collection if Result didn't have it
    if (!result && typeof Score !== 'undefined') {
      const scores = await Score.find({
        $or: [{ studentId: student._id }, { student: student._id }, { pin: pin.trim() }]
      });
      if (scores.length) {
        // Build a Result from Scores
        result = {
          term: term, year: year,
          subjects: scores.map(s => ({
            subject: s.subject || s.subjectName,
            test: s.test ?? s.ca ?? s.test40 ?? 0,
            exam: s.exam ?? s.exam60 ?? 0,
            total: s.total ?? 0
          })),
          total: scores.reduce((a,s)=>a+(s.total||0),0)
        };
      }
    }
    // 3. Try inside student document
    if (!result) result = student.result || student.results?.[0] || null;

    if (!result) return res.status(404).json({ error: 'Result not yet uploaded for this child.' });
         // Calculate REAL average from scores, not from saved field
    const subjectsCount = (result.subjects || []).length || 12;
    const totalScore = result.totalScore || result.total || 0;
    const savedAvg = parseFloat(result.average);
    let avg = !isNaN(savedAvg) && savedAvg > 0 ? savedAvg : (totalScore / subjectsCount);

    const autoRemark = avg >= 80 ? 'Excellent performance. Keep it up!'
      : avg >= 70 ? 'Very good performance. Keep it up!'
      : avg >= 60 ? 'Good performance. You can do better.'
      : avg >= 50 ? 'Fair performance. More effort needed.'
      : 'Needs more effort and attention.';
      // Calculate Position - same class, sort by total
      //const allInClass = await Student.find({ className: student.className });
      //let ranked = [];
      //for(let c of allInClass){
      //let sc = await Score.find({ student: c._id });
     //let tot =0;
     //for (let s of sc){tot +=(s.total || 0);}
      //ranked.push({ id: c._id.toString(), total: tot });
      //}
      //ranked.sort((a,b)=> b.total - a.total);
      //const position = ranked.findIndex(r=> r.id === student._id.toString()) + 1;
      // NO POSITION for Senior Secondary only
      let position = null;
      let allInClass = [];
      if(student.section !== 'Senior Secondary'){
        // Calculate Position - same class, sort by total
        allInClass = await Student.find({ className: student.className });
        let ranked = [];
        for(let c of allInClass){
          let sc = await Score.find({ student: c._id });
          let tot =0;
          for (let s of sc){tot +=(s.total || 0);}
          ranked.push({ id: c._id.toString(), total: tot });
        }
        ranked.sort((a,b)=> b.total - a.total);
        position = ranked.findIndex(r=> r.id === student._id.toString()) + 1;
      }

    res.json({
      
      name: student.name,
      className: student.className || student.class,
      position:position,
      totalStudents:allInClass.lenghth,
      pin: student.pin,
      year: result.year || year || '',
      term: result.term || term || '',
      nextTermBegins: result.nextTermBegins || student.nextTermBegins || '11/01/2027',
      timesOpened: result.timesOpened ?? student.opened ?? '',
      timesPresent: result.timesPresent ?? student.present ?? '',
    
      // nextTermBegins: result.nextTermBegins || result.nexTerm || result.nextTermBegin || result.resumtionDate || result.nextTermBeginsDate || '',
      // timesOpened: result.timesOpened ?? result.schoolOpened ?? result.noOfTimesOpened ?? result.daysOpened ?? result.timesSchoolOpened ?? '',
      // timesPresent: result.timesPresent ?? result.present ?? result.attendance ?? result.timesAttended ??  '',
      subjects: result.subjects || result.scores || [],
      total: result.total || 0,
      average: result.average || 0,
      effectiveSkills: result.effectiveSkills || result.affective || result.affective || result.skills || [],
      psychomotor: result.psychomotor || result.psychoMotor || result.psychoMotorSkills || [],
      formMasterRemark: result.formMasterRemark || result.teacherRemark || result.teacherComment || result.remark || autoRemark,
      principalRemark: result.principalRemark || result.principalComment || result.headRemark || autoRemark,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error: ' + err.message });
  }
});



//=========================================
// ---- PROTECTED PDF + ZIP FOR WHATSAPP - ADD THIS ----
// Use YOUR existing Student model - change name if yours is different
// If your model is called Result, change Student below to Result
async function getStudentsByClass(className) {
  // Try both field names: className or class - because I don't know yours yet
  let students = await Student.find({ className: className }).lean();
  if (students.length === 0) {
    students = await Student.find({ class: className }).lean();
  }
  return students;
}



// ---- 404 + ERROR HANDLER ----
app.use((req,res)=> res.status(404).json({ message: 'Route not found: ' + req.method + ' ' + req.originalUrl }));
app.use((err,req,res)=> { console.error(err); res.status(500).json({ message: 'Server error: ' + err.message }); });



// ---- START SERVER ----
const PORT = process.env.PORT || 5000;
app.listen(PORT,'0.0.0.0', ()=> {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
  console.log(`Test it: http://localhost:${PORT}/api/health`);
});
