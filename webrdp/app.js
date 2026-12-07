import path from 'node:path';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { fileURLToPath } from 'node:url';

import express from 'express';
import expressSession from 'express-session';
import validator from 'validator';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import morgan from 'morgan';
import { Server as SocketIOServer } from 'socket.io';

import config from './lib/config.js';
import { basicAuth } from './lib/auth.js';
import socketHandler from './socket/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function sanitizeHost(rawHost) {
  if (!rawHost) return config.rdp.host;
  const h = String(rawHost).trim();
  if (validator.isIP(h) || validator.isFQDN(h) || /^[a-zA-Z0-9._-]+$/.test(h)) {
    return h;
  }
  return config.rdp.host;
}

export function createApp() {
  const sessionSecret = config.session.secret || crypto.randomBytes(32).toString('hex');
  const disableBasicAuth = process.env.WEBRDP_DISABLE_BASIC_AUTH === '1';

  const sessionMiddleware = expressSession({
    secret: sessionSecret,
    name: config.session.name || 'WebRDP',
    resave: true,
    saveUninitialized: false,
    unset: 'destroy'
  });

  const app = express();
  app.set('trust proxy', 'loopback');

  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'", "ws:", "wss:"],
        upgradeInsecureRequests: null
      }
    }
  }));

  app.use(rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 2000,
    standardHeaders: true,
    legacyHeaders: false
  }));

  if (process.env.NODE_ENV !== 'test') {
    app.use(morgan('combined'));
  }

  app.use(sessionMiddleware);
  if (!disableBasicAuth) {
    app.use(basicAuth);
  }

  // Serve client static files under both /rdp (WebVPN proxy prefix) and / (standalone)
  const clientDir = path.join(__dirname, '/client');
  app.use('/rdp', express.static(clientDir));
  app.use(express.static(clientDir));

  const handleRdpPage = (req, res) => {
    const rawHost = req.params.host || req.query.host || '';
    req.session.rdp = {
      host: sanitizeHost(rawHost),
      port: (validator.isInt(req.query.port + '', { min: 1, max: 65535 }) &&
        req.query.port) || config.rdp.port,
      header: {
        name: req.query.header || config.header.text,
        background: req.query.headerBackground || config.header.background
      },
      allowreplay: validator.isBoolean(req.headers.allowreplay + '') || false,
      log: {
        screencapture: config.logging.logScreenOnMouseclicks || false
      },
      readyTimeout: (validator.isInt(req.query.readyTimeout + '', { min: 1, max: 300000 }) &&
        req.query.readyTimeout) || config.rdp.readyTimeout
    };

    if (req.session.rdp.header.name) {
      req.session.rdp.header.name = validator.escape(req.session.rdp.header.name);
    }
    if (req.session.rdp.header.background) {
      req.session.rdp.header.background = validator.escape(req.session.rdp.header.background);
    }

    res.sendFile(path.join(__dirname, '/client/html/client.html'));
  };

  // Routes
  app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '/client/html/index.html'));
  });

  app.get('/rdp', (req, res) => {
    res.sendFile(path.join(__dirname, '/client/html/client.html'));
  });

  app.get('/rdp/', (req, res) => {
    res.sendFile(path.join(__dirname, '/client/html/client.html'));
  });

  app.get('/rdp/host/:host?', handleRdpPage);

  // Support /rdp/<host> or /rdp/<user@host:port> directly
  app.get('/rdp/:host', (req, res, next) => {
    const seg = req.params.host || '';
    if (seg === 'css' || seg === 'js' || seg === 'img' || seg === 'html' || seg === 'socket.io') {
      return next();
    }
    return handleRdpPage(req, res);
  });

  app.use((req, res) => {
    res.status(404).send("Sorry can't find that!");
  });

  app.use((err, req, res, _next) => {
    console.error(err.stack);
    res.status(500).send('Something broke!');
  });

  let server;
  if (config.tls.keyPath && config.tls.certPath) {
    const tlsOptions = {
      key: fs.readFileSync(config.tls.keyPath),
      cert: fs.readFileSync(config.tls.certPath)
    };
    server = https.createServer(tlsOptions, app);
  } else {
    server = http.createServer(app);
  }

  const socketPath = process.env.WEBRDP_SOCKET_PATH || '/rdp/socket.io';
  const io = new SocketIOServer(server, {
    path: socketPath,
    cors: {
      origin: false
    }
  });

  io.engine.use(sessionMiddleware);
  io.on('connection', socketHandler);

  return { app, server, io, config };
}

const isMainModule = process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  const instance = createApp();
  const listenPort = config.listen.port || 4200;
  const listenIp = config.listen.ip || '127.0.0.1';

  instance.server.listen(listenPort, listenIp, () => {
    console.log(`WebRDP listening on ${config.tls.keyPath ? 'https' : 'http'}://${listenIp}:${listenPort}`);
  });
}

export { config };
