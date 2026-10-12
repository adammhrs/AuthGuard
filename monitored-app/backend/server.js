require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');

const authRoutes = require('./routes/auth');

const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());

// Serve the simulated web application's static frontend (login form, etc.)
// Uses an absolute path so it works regardless of the process's working
// directory (important for portability - see README).
app.use(express.static(path.join(__dirname, '../frontend')));

// Health check - confirms the Monitored Environment service is running
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'monitored-app (Monitored Environment)',
    timestamp: new Date().toISOString()
  });
});

// Authentication event generator routes (Phase 3):
//   POST /api/auth/login
//   POST /api/auth/password-reset
//   GET  /api/auth/accounts
app.use('/api/auth', authRoutes);

app.listen(PORT, () => {
  console.log(`Monitored Environment app running on http://localhost:${PORT}`);
});
