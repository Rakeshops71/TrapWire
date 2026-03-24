require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const connectDB = require('./config/db');
const { initHoneypotPorts } = require('./services/honeypotService');
const { startCronJobs } = require('./services/cronService');

const app = express();
const server = http.createServer(app);

// Socket.io - real-time event push
const io = new Server(server, {
  cors: { origin: process.env.CLIENT_URL || 'http://localhost:3000', methods: ['GET', 'POST'] }
});

// Make io accessible throughout app
app.set('io', io);

// Connect database
connectDB();

// Core middleware
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.CLIENT_URL || 'http://localhost:3000', credentials: true }));
app.use(express.json());
app.use(morgan('dev'));

// ─── Routes ───────────────────────────────────────────────────────────────────
app.use('/api/auth',       require('./routes/auth'));
app.use('/api/traps',      require('./routes/traps'));
app.use('/api/events',     require('./routes/events'));
app.use('/api/attackers',  require('./routes/attackers'));
app.use('/api/dashboard',  require('./routes/dashboard'));
app.use('/api/reports',    require('./routes/reports'));
app.use('/api/playbooks',  require('./routes/playbooks'));
app.use('/api/intel',      require('./routes/intel'));

// ─── Trap trigger endpoint (public - no auth) ─────────────────────────────────
// This is the URL embedded in canary tokens. Must be fast and silent.
app.use('/t', require('./routes/trigger'));

// ─── Honeypot catch-all routes ────────────────────────────────────────────────
app.use('/admin',          require('./routes/honeypotWeb'));
app.use('/wp-admin',       require('./routes/honeypotWeb'));
app.use('/phpmyadmin',     require('./routes/honeypotWeb'));
app.use('/.env',           require('./routes/honeypotWeb'));
app.use('/api/v1',         require('./routes/honeypotWeb'));

// Socket.io connection handling
io.on('connection', (socket) => {
  console.log(`Dashboard client connected: ${socket.id}`);
  socket.on('join-workspace', (workspaceId) => {
    socket.join(`workspace-${workspaceId}`);
  });
  socket.on('disconnect', () => {
    console.log(`Dashboard client disconnected: ${socket.id}`);
  });
});

// Start TCP honeypot listeners
initHoneypotPorts(io);

// Start background cron jobs (weekly AI digest, cleanup)
startCronJobs();

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`
  ╔══════════════════════════════════════╗
  ║   TrapWire Server running on :${PORT}   ║
  ║   TCP Honeypots: active              ║
  ║   Real-time socket: ready            ║
  ╚══════════════════════════════════════╝
  `);
});

module.exports = { app, io };
