require('dotenv').config();
const express = require('express');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());
app.use(express.static('../frontend'));

// Health check - confirms the Monitored Environment service is running
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'monitored-app (Monitored Environment)',
    timestamp: new Date().toISOString()
  });
});

// TODO (Phase 3): login, failed login, password reset, privileged login routes
// that generate authentication events and forward them to the Monitoring Platform.

app.listen(PORT, () => {
  console.log(`Monitored Environment app running on http://localhost:${PORT}`);
});
