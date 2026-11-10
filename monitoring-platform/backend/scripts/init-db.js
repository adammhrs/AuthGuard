// Manual database initialisation script — for anyone running PostgreSQL
// locally instead of via Docker (docker-compose auto-runs init.sql +
// schema.sql on first container start, so this script is NOT needed in that
// case).
//
// Usage:
//   node scripts/init-db.js
//
// Requires the same .env used by server.js (DB_HOST, DB_PORT, DB_NAME,
// DB_USER, DB_PASSWORD).

require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');

const pool = new Pool({
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: true } : false
});

async function run() {
  const initSql = fs.readFileSync(path.join(__dirname, '../config/init.sql'), 'utf8');
  const schemaSql = fs.readFileSync(path.join(__dirname, '../config/schema.sql'), 'utf8');

  const client = await pool.connect();
  try {
    console.log('Applying init.sql (extensions)...');
    await client.query(initSql);

    console.log('Applying schema.sql (tables, indexes, reference data)...');
    await client.query(schemaSql);

    console.log('Database schema initialised successfully.');
  } finally {
    client.release();
    await pool.end();
  }
}

run().catch((err) => {
  console.error('Database initialisation failed:', err.message);
  process.exit(1);
});
