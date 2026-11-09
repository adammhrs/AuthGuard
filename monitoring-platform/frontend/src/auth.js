// Dashboard session: sign in, keep the token for this browser tab, and send it
// with every API request.
//
// The token is kept in sessionStorage, so it disappears when the tab is
// closed, and it also expires on the server after a few hours.

import axios from 'axios';
import { API_BASE } from './lib.js';

const KEY = 'authguard-session';

export function loadSession() {
  try {
    const session = JSON.parse(sessionStorage.getItem(KEY));
    if (session && session.token && new Date(session.expiresAt) > new Date()) {
      return session;
    }
  } catch {
    /* no usable session */
  }
  return null;
}

function saveSession(session) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(session));
  } catch {
    /* storage unavailable; the session lasts until the page reloads */
  }
  memorySession = session;
}

export function clearSession() {
  memorySession = null;
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* nothing to clear */
  }
}

// Fallback for browsers that block sessionStorage.
let memorySession = null;

function currentSession() {
  return loadSession() ?? memorySession;
}

// All dashboard requests go through this client.
export const api = axios.create({ baseURL: API_BASE });

let onExpired = () => {};
export function setOnExpired(handler) {
  onExpired = handler;
}

api.interceptors.request.use((config) => {
  const session = currentSession();
  if (session) {
    config.headers.Authorization = `Bearer ${session.token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const isLogin = String(error.config?.url || '').includes('/auth/login');
    if (error.response?.status === 401 && !isLogin) {
      clearSession();
      onExpired();
    }
    return Promise.reject(error);
  }
);

export async function signIn(username, password) {
  const { data } = await api.post('/auth/login', { username, password });
  saveSession(data);
  return data;
}
