import { useEffect, useState } from 'react';
import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000/api';

function App() {
  const [status, setStatus] = useState('checking...');

  useEffect(() => {
    axios
      .get(`${API_BASE}/health`)
      .then((res) => setStatus(res.data.status))
      .catch(() => setStatus('unreachable'));
  }, []);

  return (
    <div style={{ fontFamily: 'sans-serif', padding: '2rem' }}>
      <h1>Explainable Alert Dashboard</h1>
      <p>Monitoring Platform backend status: <strong>{status}</strong></p>
      {/* TODO (Phase 8): Overview, Alert List, Alert Details, Event Monitoring, Risk Visualisation */}
    </div>
  );
}

export default App;
