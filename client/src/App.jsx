import React, { createContext, useContext, useState, useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate, NavLink, useNavigate } from 'react-router-dom';
import { io } from 'socket.io-client';
import './index.css';

// Pages
import Dashboard   from './pages/Dashboard';
import Traps       from './pages/Traps';
import Events      from './pages/Events';
import EventDetail from './pages/EventDetail';
import Attackers   from './pages/Attackers';
import AttackerProfile from './pages/AttackerProfile';
import Playbooks   from './pages/Playbooks';
import Reports     from './pages/Reports';
import Login       from './pages/Login';

// ── Auth Context ──────────────────────────────────────────────────────────────
export const AuthContext = createContext(null);
export const SocketContext = createContext(null);

export function useAuth()   { return useContext(AuthContext); }
export function useSocket() { return useContext(SocketContext); }

function App() {
  const [user, setUser]     = useState(() => JSON.parse(localStorage.getItem('tw_user') || 'null'));
  const [token, setToken]   = useState(() => localStorage.getItem('tw_token') || null);
  const [socket, setSocket] = useState(null);

  useEffect(() => {
    if (!token) return;
    const s = io(process.env.REACT_APP_SERVER_URL || 'http://localhost:5000', {
      auth: { token }
    });
    s.on('connect', () => console.log('Socket connected'));
    setSocket(s);
    return () => s.disconnect();
  }, [token]);

  const login = (userData, tok, refresh) => {
    localStorage.setItem('tw_user', JSON.stringify(userData));
    localStorage.setItem('tw_token', tok);
    localStorage.setItem('tw_refresh', refresh);
    setUser(userData); setToken(tok);
  };
  const logout = () => {
    localStorage.clear(); setUser(null); setToken(null);
    socket?.disconnect(); setSocket(null);
  };

  return (
    <AuthContext.Provider value={{ user, token, login, logout }}>
      <SocketContext.Provider value={socket}>
        <BrowserRouter>
          {user ? <AppLayout><AppRoutes /></AppLayout> : <Routes><Route path="*" element={<Login />} /></Routes>}
        </BrowserRouter>
      </SocketContext.Provider>
    </AuthContext.Provider>
  );
}

// ── Sidebar Layout ────────────────────────────────────────────────────────────
function AppLayout({ children }) {
  const { user, logout } = useAuth();
  const socket = useSocket();
  const [liveCount, setLiveCount] = useState(0);
  const [toasts, setToasts] = useState([]);

  useEffect(() => {
    if (!socket) return;
    socket.on('new-event', (evt) => {
      setLiveCount(c => c + 1);
      if (evt.riskLevel === 'high' || evt.riskLevel === 'critical') {
        addToast(evt);
      }
    });
    return () => socket.off('new-event');
  }, [socket]);

  const addToast = (evt) => {
    const id = Date.now();
    setToasts(t => [...t.slice(-3), { id, ...evt }]);
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 6000);
  };

  const navItems = [
    { to: '/',          icon: '⬡', label: 'Dashboard' },
    { to: '/traps',     icon: '🪤', label: 'Traps' },
    { to: '/events',    icon: '⚡', label: 'Events', badge: liveCount > 0 ? liveCount : null },
    { to: '/attackers', icon: '👤', label: 'Attackers' },
    { to: '/playbooks', icon: '⚙️', label: 'Playbooks' },
    { to: '/reports',   icon: '📊', label: 'Reports' },
  ];

  return (
    <div style={{ display: 'flex', minHeight: '100vh' }}>
      {/* Sidebar */}
      <aside style={{
        width: 220, background: 'var(--bg-secondary)', borderRight: '1px solid var(--border)',
        display: 'flex', flexDirection: 'column', position: 'fixed', height: '100vh', zIndex: 100
      }}>
        {/* Logo */}
        <div style={{ padding: '20px 20px 16px', borderBottom: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div style={{
              width: 32, height: 32, background: 'linear-gradient(135deg, #3b82f6, #a855f7)',
              borderRadius: 8, display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 16
            }}>🪤</div>
            <div>
              <div style={{ fontWeight: 700, fontSize: 15, color: 'var(--text-primary)' }}>TrapWire</div>
              <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Threat Detection</div>
            </div>
          </div>
        </div>

        {/* Live status */}
        <div style={{ padding: '10px 20px', borderBottom: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11 }}>
            <span className="live-dot pulse-dot" />
            <span style={{ color: 'var(--green)' }}>Live monitoring active</span>
          </div>
        </div>

        {/* Nav */}
        <nav style={{ flex: 1, padding: '12px 0', overflowY: 'auto' }}>
          {navItems.map(item => (
            <NavLink key={item.to} to={item.to} end={item.to === '/'}
              style={({ isActive }) => ({
                display: 'flex', alignItems: 'center', gap: 10,
                padding: '9px 20px', textDecoration: 'none', fontSize: 13,
                color: isActive ? 'var(--text-primary)' : 'var(--text-muted)',
                background: isActive ? 'var(--bg-hover)' : 'transparent',
                borderRight: isActive ? '2px solid var(--accent)' : '2px solid transparent',
                transition: 'all 0.15s'
              })}>
              <span>{item.icon}</span>
              <span style={{ flex: 1 }}>{item.label}</span>
              {item.badge && (
                <span style={{
                  background: 'var(--red)', color: '#fff', borderRadius: 10,
                  padding: '1px 6px', fontSize: 10, fontWeight: 700
                }}>{item.badge > 99 ? '99+' : item.badge}</span>
              )}
            </NavLink>
          ))}
        </nav>

        {/* User */}
        <div style={{ padding: 16, borderTop: '1px solid var(--border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
            <div style={{
              width: 28, height: 28, borderRadius: '50%', background: 'var(--accent)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 12, fontWeight: 700
            }}>{user?.name?.[0]?.toUpperCase()}</div>
            <div>
              <div style={{ fontSize: 12, fontWeight: 500 }}>{user?.name}</div>
              <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>{user?.role}</div>
            </div>
          </div>
          <button className="btn btn-ghost" style={{ width: '100%', justifyContent: 'center', fontSize: 12 }} onClick={logout}>
            Sign out
          </button>
        </div>
      </aside>

      {/* Main content */}
      <main style={{ marginLeft: 220, flex: 1, minHeight: '100vh', background: 'var(--bg-primary)' }}>
        {children}
      </main>

      {/* Toast notifications */}
      <div style={{ position: 'fixed', bottom: 24, right: 24, zIndex: 999, display: 'flex', flexDirection: 'column', gap: 8 }}>
        {toasts.map(t => (
          <div key={t.id} className="animate-slide" style={{
            background: 'var(--bg-card)', border: `1px solid ${t.riskLevel === 'critical' ? 'var(--purple)' : 'var(--red)'}`,
            borderRadius: 10, padding: '12px 16px', minWidth: 280, maxWidth: 340,
            boxShadow: '0 8px 30px rgba(0,0,0,0.4)'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
              <span className="live-dot" style={{ background: t.riskLevel === 'critical' ? 'var(--purple)' : 'var(--red)' }} />
              <span style={{ fontWeight: 600, fontSize: 12 }}>Trap Triggered</span>
              <span className={`badge badge-${t.riskLevel}`}>{t.riskLevel}</span>
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              <span className="mono">{t.ip}</span> · {t.country}
            </div>
            {t.badges?.length > 0 && (
              <div style={{ display: 'flex', gap: 4, marginTop: 6, flexWrap: 'wrap' }}>
                {t.badges.map(b => <span key={b} className="badge badge-intel" style={{ fontSize: 9 }}>{b}</span>)}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/"                   element={<Dashboard />} />
      <Route path="/traps"              element={<Traps />} />
      <Route path="/events"             element={<Events />} />
      <Route path="/events/:id"         element={<EventDetail />} />
      <Route path="/attackers"          element={<Attackers />} />
      <Route path="/attackers/:id"      element={<AttackerProfile />} />
      <Route path="/playbooks"          element={<Playbooks />} />
      <Route path="/reports"            element={<Reports />} />
      <Route path="*"                   element={<Navigate to="/" />} />
    </Routes>
  );
}

export default App;
