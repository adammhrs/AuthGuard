require('dotenv').config();
const express = require('express');
const cors = require('cors');
const morgan = require('morgan');

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());
app.use(morgan('dev'));

// Health check - confirms the Monitoring Platform API is running.
app.get('/api/health', async (req, res) => {
  res.json({
    status: 'ok',
    service: 'monitoring-platform-backend',
    timestamp: new Date().toISOString()
  });
});

// TODO (Phase 4): POST /api/events        - receive + validate + store authentication events
// TODO (Phase 4): GET  /api/events         - retrieve stored events
// TODO (Phase 4): GET  /api/alerts         - retrieve generated alerts
// TODO (Phase 4): GET  /api/dashboard/stats - retrieve dashboard statistics
// TODO (Phase 5): Rule-Based Authentication Detection Engine
// TODO (Phase 6): Hybrid Risk-Based Alert Prioritisation Engine
// TODO (Phase 7): MITRE ATT&CK mapping + alert enrichment

app.listen(PORT, () => {
  console.log(`Monitoring Platform backend running on http://localhost:${PORT}`);
});
