
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const pool = require('./config/db');
const { runDetection } = require('./services/detection');

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());
app.use(morgan('dev'));

// Health check
app.get('/api/health', async (req, res) => {
  res.json({
    status: 'ok',
    service: 'monitoring-platform-backend',
    timestamp: new Date().toISOString()
  });
});

// Receive and store authentication events
app.post('/api/events', async (req, res) => {
  const {
    timestamp,
    event_type,
    login_status,
    username,
    user_role,
    source_ip,
    device_id
  } = req.body;

  // Validate required fields
  if (
    !timestamp ||
    !['login', 'password_reset'].includes(event_type) ||
    !username ||
    !['standard', 'privileged'].includes(user_role) ||
    !source_ip
  ) {
    return res.status(400).json({
      error: 'Invalid or missing authentication event fields'
    });
  }

  if (
    (event_type === 'login' &&
      !['success', 'failed'].includes(login_status)) ||
    (event_type === 'password_reset' && login_status != null)
  ) {
    return res.status(400).json({
      error: 'Invalid login_status for event_type'
    });
  }

  const eventDate = new Date(timestamp);

  if (Number.isNaN(eventDate.getTime())) {
    return res.status(400).json({
      error: 'timestamp must be a valid date'
    });
  }

  try {
    const query = `
      INSERT INTO authentication_events (
        event_timestamp,
        event_type,
        login_status,
        username,
        user_role,
        source_ip,
        device_id
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7)
      RETURNING event_id, event_timestamp, event_type, login_status, username, source_ip
    `;

    const values = [
      eventDate.toISOString(),
      event_type,
      login_status ?? null,
      username,
      user_role,
      source_ip,
      device_id ?? null
    ];

   const result = await pool.query(query, values);
const storedEvent = result.rows[0];

const detections = await runDetection(storedEvent);

return res.status(201).json({
  message: 'Authentication event stored successfully',
  event: storedEvent,
  detections
});
  } catch (error) {
    console.error('Failed to store authentication event:', error.message);

    return res.status(500).json({
      error: 'Failed to store authentication event'
    });
  }
});

app.listen(PORT, () => {
  console.log(`Monitoring Platform backend running on http://localhost:${PORT}`);
});
