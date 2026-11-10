
const path = require('path');
const express = require('express');
const cors = require('cors');

const authRoutes = require('./routes/auth');

const app = express();
// Behind a hosting proxy (e.g. Render), take the client IP from X-Forwarded-For.
// Not set locally, so local behaviour is unchanged.
if (process.env.TRUST_PROXY) {
  app.set('trust proxy', Number(process.env.TRUST_PROXY));
}
const PORT = process.env.PORT || 4000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../frontend')));

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'monitored-app (Monitored Environment)',
    timestamp: new Date().toISOString()
  });
});

app.use('/api/auth', authRoutes);

app.listen(PORT, () => {
  console.log(`Monitored Environment app running on http://localhost:${PORT}`);
});
