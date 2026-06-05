const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');
const db = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;

// Body parser
app.use(express.json());

// Serve static files from public directory
app.use(express.static(path.join(__dirname, 'public')));

// Set secure session middleware
app.use(session({
  name: 'shield.sid', // custom session cookie name
  secret: crypto.randomBytes(32).toString('hex'), // cryptographically secure random secret
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true, // Prevents client-side JS from accessing the session cookie (MITM/XSS protection)
    secure: false,  // Set to true if running over HTTPS. False for localhost testing.
    sameSite: 'strict', // Protects against CSRF attacks
    maxAge: 15 * 60 * 1000 // Session expires in 15 minutes of inactivity
  }
}));

// Custom CSRF Protection Middleware
app.use((req, res, next) => {
  // Generate CSRF token if not exists
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  }
  next();
});

// Middleware to set custom security headers on every response
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff'); // Prevents MIME sniffing
  res.setHeader('X-Frame-Options', 'DENY'); // Prevents Clickjacking attacks
  res.setHeader('X-XSS-Protection', '1; mode=block'); // XSS Protection
  res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; script-src 'self';");
  next();
});

// Custom Auth Middleware
function requireAuth(req, res, next) {
  if (req.session && req.session.userId && req.session.loggedIn) {
    next();
  } else {
    res.status(401).json({ 
      success: false, 
      message: 'Unauthorized access. Session invalid or expired.',
      serverLogs: ['[WARN] Access denied: Session not found or unauthorized.']
    });
  }
}

// Rate limiters to prevent brute-force attacks
const authRateLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10, // Limit to 10 requests per IP per minute
  handler: (req, res) => {
    res.status(429).json({
      success: false,
      message: 'Too many requests. Please wait a minute before retrying.',
      serverLogs: [`[ALERT] Rate limit exceeded on IP ${req.ip}. Blocking authentication request.`]
    });
  }
});

/**
 * CSRF Validation Helper
 */
function validateCsrfToken(req, clientToken) {
  return req.session.csrfToken && req.session.csrfToken === clientToken;
}

/**
 * LIVE SERVER LOGGING HELPER
 */
function getTimestamp() {
  const now = new Date();
  return now.toTimeString().split(' ')[0];
}

// ==========================================
// API ROUTES
// ==========================================

// Get session details & CSRF token on load
app.get('/api/session-info', (req, res) => {
  const logs = [];
  logs.push(`[${getTimestamp()}] [INFO] GET /api/session-info requested.`);
  logs.push(`[${getTimestamp()}] [SECURE] CSRF token verified/issued.`);
  logs.push(`[${getTimestamp()}] [SECURE] Session HTTPOnly Cookie checked.`);

  res.json({
    csrfToken: req.session.csrfToken,
    loggedIn: !!(req.session && req.session.userId && req.session.loggedIn),
    email: req.session ? req.session.email : null,
    serverLogs: logs
  });
});

// 1. USER REGISTRATION
app.post('/api/register', authRateLimiter, async (req, res) => {
  const { email, password, csrfToken } = req.body;
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] Registration request received for: ${email || 'unknown'}`);

  // Validate CSRF
  if (!validateCsrfToken(req, csrfToken)) {
    logs.push(`[${getTimestamp()}] [DANGER] CSRF validation failed! Blocked registration.`);
    return res.status(403).json({ success: false, message: 'Invalid CSRF token.', serverLogs: logs });
  }
  logs.push(`[${getTimestamp()}] [SECURE] CSRF token successfully validated.`);

  // Input Validation
  if (!email || !password) {
    logs.push(`[${getTimestamp()}] [WARN] Registration failed: Missing email or password.`);
    return res.status(400).json({ success: false, message: 'Email and password are required.', serverLogs: logs });
  }

  // Email regex
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email) || email.length > 80) {
    logs.push(`[${getTimestamp()}] [WARN] Input validation failed: Invalid email format.`);
    return res.status(400).json({ success: false, message: 'Invalid email format (must be valid email under 80 chars).', serverLogs: logs });
  }

  // Password Strength Check
  const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;
  if (!passwordRegex.test(password)) {
    logs.push(`[${getTimestamp()}] [WARN] Input validation failed: Password strength requirements not met.`);
    return res.status(400).json({ 
      success: false, 
      message: 'Password must be at least 8 characters long, containing an uppercase letter, lowercase letter, number, and special character.', 
      serverLogs: logs 
    });
  }
  logs.push(`[${getTimestamp()}] [SECURE] Input validation passed: Secure parameters matched.`);

  try {
    // Hash password with bcrypt
    logs.push(`[${getTimestamp()}] [SECURE] Hashing password using bcrypt (rounds = 12)...`);
    const saltRounds = 12;
    const hash = await bcrypt.hash(password, saltRounds);
    logs.push(`[${getTimestamp()}] [SECURE] Password hashed. Salt generated.`);

    // Insert user into SQLite
    logs.push(`[${getTimestamp()}] [SECURE] Executing parameterized insert into SQLite.`);
    const result = await db.createUser(email, hash);
    logs.push(result.auditLog.query);
    logs.push(`[${getTimestamp()}] [SUCCESS] User created. Assigned User ID: ${result.id}`);

    res.json({
      success: true,
      message: 'Registration successful! You can now log in.',
      serverLogs: logs
    });
  } catch (error) {
    console.error(error);
    const errText = error.err && error.err.message ? error.err.message : 'Database error';
    if (errText.includes('UNIQUE constraint')) {
      logs.push(`[${getTimestamp()}] [WARN] Registration blocked: Email already registered.`);
      return res.status(409).json({ success: false, message: 'Email already registered.', serverLogs: logs });
    }
    logs.push(`[${getTimestamp()}] [DANGER] Internal Server Error: ${errText}`);
    res.status(500).json({ success: false, message: 'An internal error occurred.', serverLogs: logs });
  }
});

// 2. USER LOGIN
app.post('/api/login', authRateLimiter, async (req, res) => {
  const { email, password, sqlProtection, csrfToken } = req.body;
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] Login request initiated for email: ${email || 'unknown'}`);
  logs.push(`[${getTimestamp()}] [INFO] SQL Injection Protection toggle: ${sqlProtection ? 'ENABLED' : 'DISABLED'}`);

  // Validate CSRF
  if (!validateCsrfToken(req, csrfToken)) {
    logs.push(`[${getTimestamp()}] [DANGER] CSRF validation failed! Blocked login.`);
    return res.status(403).json({ success: false, message: 'Invalid CSRF token.', serverLogs: logs });
  }
  logs.push(`[${getTimestamp()}] [SECURE] CSRF token successfully validated.`);

  if (!email) {
    logs.push(`[${getTimestamp()}] [WARN] Login failed: Missing email address.`);
    return res.status(400).json({ success: false, message: 'Email is required.', serverLogs: logs });
  }

  try {
    let userRow;
    let auditLog;

    if (sqlProtection) {
      // SAFE: Parameterized Query
      logs.push(`[${getTimestamp()}] [SECURE] Running parameterized database query...`);
      const dbResult = await db.getUserByEmailSecure(email);
      userRow = dbResult.row;
      auditLog = dbResult.auditLog;
    } else {
      // UNSAFE: Direct interpolation
      logs.push(`[${getTimestamp()}] [VULNERABLE] Running direct string-interpolated query (SQL INJECTION RISK!)...`);
      const dbResult = await db.getUserByEmailUnsafe(email);
      userRow = dbResult.row;
      auditLog = dbResult.auditLog;
    }

    logs.push(`[${getTimestamp()}] [QUERY] Executed: "${auditLog.query}"`);
    if (auditLog.params && auditLog.params.length > 0) {
      logs.push(`[${getTimestamp()}] [QUERY] Parameters: [${auditLog.params.join(', ')}]`);
    }

    // SQL Injection bypass logic
    if (!sqlProtection && userRow) {
      // If SQL protection is off, and we retrieved a user row, check if the password field was bypassed.
      // E.g., if the user typed: admin@example.com' OR '1'='1
      // In SQLite, raw SELECT matches first row. If password verification is bypassed in code too, we simulate it here.
      const isSqlInjectionBypass = email.includes("'") || email.includes('--') || email.toLowerCase().includes('or');
      if (isSqlInjectionBypass) {
        logs.push(`[${getTimestamp()}] [DANGER] SQL Injection payload detected & executed successfully!`);
        logs.push(`[${getTimestamp()}] [DANGER] BYPASSING password comparison checks. SQL Injection Successful.`);
        
        // Log in user directly without password checks
        if (userRow.two_factor_enabled) {
          req.session.awaiting_2fa_user_id = userRow.id;
          logs.push(`[${getTimestamp()}] [2FA] User setup with 2FA. Session blocked, awaiting verification...`);
          return res.json({
            success: true,
            status: '2fa_required',
            message: '2FA token required.',
            serverLogs: logs
          });
        }

        req.session.userId = userRow.id;
        req.session.email = userRow.email;
        req.session.loggedIn = true;
        
        logs.push(`[${getTimestamp()}] [SUCCESS] Logged in as user ID: ${userRow.id} (${userRow.email})`);
        return res.json({
          success: true,
          status: 'success',
          message: 'Login successful via SQL Injection bypass!',
          serverLogs: logs
        });
      }
    }

    // Normal Login Verification Flow
    if (!userRow) {
      logs.push(`[${getTimestamp()}] [WARN] Authentication failed: User not found.`);
      // Run dummy hash check to prevent timing analysis (prevents user enumeration via query response duration)
      logs.push(`[${getTimestamp()}] [SECURE] Executing dummy bcrypt verification (prevents user timing analysis)...`);
      await bcrypt.compare('dummyPassword123', '$2a$12$Z0tT0dUMMypasswordhash12345678901234567890123456789');
      return res.status(401).json({ success: false, message: 'Invalid email or password.', serverLogs: logs });
    }

    // Compare Password hashes
    logs.push(`[${getTimestamp()}] [SECURE] Checking password against stored bcrypt hash...`);
    const passwordMatch = await bcrypt.compare(password, userRow.password_hash);

    if (!passwordMatch) {
      logs.push(`[${getTimestamp()}] [WARN] Authentication failed: Password hash mismatch.`);
      return res.status(401).json({ success: false, message: 'Invalid email or password.', serverLogs: logs });
    }

    logs.push(`[${getTimestamp()}] [SUCCESS] Password verification successful.`);

    // 2FA Verification check
    if (userRow.two_factor_enabled) {
      req.session.awaiting_2fa_user_id = userRow.id;
      logs.push(`[${getTimestamp()}] [2FA] User has 2FA enabled. Multi-factor verification requested.`);
      return res.json({
        success: true,
        status: '2fa_required',
        message: 'Two-Factor Authentication token required.',
        serverLogs: logs
      });
    }

    // Establish complete session
    req.session.userId = userRow.id;
    req.session.email = userRow.email;
    req.session.loggedIn = true;
    logs.push(`[${getTimestamp()}] [SUCCESS] Session established for user: ${userRow.email}`);

    res.json({
      success: true,
      status: 'success',
      message: 'Login successful!',
      serverLogs: logs
    });

  } catch (error) {
    console.error(error);
    const errText = error.err ? error.err.message : 'Database error';
    logs.push(`[${getTimestamp()}] [DANGER] Query Error: ${errText}`);
    res.status(500).json({ success: false, message: `Database query error: ${errText}`, serverLogs: logs });
  }
});

// 3. 2FA VERIFICATION (during login)
app.post('/api/verify-2fa', authRateLimiter, async (req, res) => {
  const { code, csrfToken } = req.body;
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] 2FA verification attempt.`);

  if (!validateCsrfToken(req, csrfToken)) {
    logs.push(`[${getTimestamp()}] [DANGER] CSRF validation failed! Blocked 2FA.`);
    return res.status(403).json({ success: false, message: 'Invalid CSRF token.', serverLogs: logs });
  }

  const userId = req.session.awaiting_2fa_user_id;
  if (!userId) {
    logs.push(`[${getTimestamp()}] [WARN] 2FA failed: No pending authentication found in session.`);
    return res.status(400).json({ success: false, message: 'No pending authentication session found.', serverLogs: logs });
  }

  if (!code || code.length !== 6 || isNaN(Number(code))) {
    logs.push(`[${getTimestamp()}] [WARN] 2FA validation failed: Token must be a 6-digit number.`);
    return res.status(400).json({ success: false, message: 'Token must be a 6-digit number.', serverLogs: logs });
  }

  try {
    // Fetch user details from database
    const dbResult = await db.getUserByEmailSecure(''); // get helper or direct SQL query
    // Let's create a helper query directly using database path inside database.js or query it here.
    // Let's use a quick local query.
    // Actually, database.js doesn't have a getUserById. Let's retrieve user from SQLite manually:
    const sqlite3 = require('sqlite3').verbose();
    const dbPath = path.join(__dirname, 'auth.db');
    const localDb = new sqlite3.Database(dbPath);

    localDb.get('SELECT * FROM users WHERE id = ?', [userId], async (err, userRow) => {
      localDb.close();
      if (err || !userRow) {
        logs.push(`[${getTimestamp()}] [DANGER] Failed to retrieve user for 2FA validation.`);
        return res.status(500).json({ success: false, message: 'Database error.', serverLogs: logs });
      }

      logs.push(`[${getTimestamp()}] [SECURE] Verifying TOTP token against secret...`);
      const verified = speakeasy.totp.verify({
        secret: userRow.two_factor_secret,
        encoding: 'base32',
        token: code,
        window: 1 // Allow 1 step grace period (±30 seconds)
      });

      if (!verified) {
        logs.push(`[${getTimestamp()}] [WARN] 2FA verification failed: Token key mismatch.`);
        return res.status(401).json({ success: false, message: 'Invalid verification token.', serverLogs: logs });
      }

      logs.push(`[${getTimestamp()}] [SUCCESS] TOTP Token successfully verified.`);
      
      // Log in user
      req.session.userId = userRow.id;
      req.session.email = userRow.email;
      req.session.loggedIn = true;
      delete req.session.awaiting_2fa_user_id;

      logs.push(`[${getTimestamp()}] [SUCCESS] Session established for user: ${userRow.email}`);
      res.json({
        success: true,
        message: '2FA authentication successful!',
        serverLogs: logs
      });
    });
  } catch (error) {
    logs.push(`[${getTimestamp()}] [DANGER] 2FA validation error: ${error.message}`);
    res.status(500).json({ success: false, message: 'Error validating 2FA token.', serverLogs: logs });
  }
});

// 4. SETUP 2FA (dashboard - generate secret/QR)
app.post('/api/setup-2fa', requireAuth, async (req, res) => {
  const { csrfToken } = req.body;
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] Generating new 2FA TOTP configurations...`);

  if (!validateCsrfToken(req, csrfToken)) {
    logs.push(`[${getTimestamp()}] [DANGER] CSRF validation failed! Blocked 2FA setup.`);
    return res.status(403).json({ success: false, message: 'Invalid CSRF token.', serverLogs: logs });
  }

  try {
    const secret = speakeasy.generateSecret({
      name: `ShieldLogin:${req.session.email}`,
      length: 20
    });

    req.session.temp_2fa_secret = secret.base32;
    logs.push(`[${getTimestamp()}] [SECURE] Generated cryptographically strong 2FA base32 secret.`);

    const qrCodeUrl = await qrcode.toDataURL(secret.otpauth_url);
    logs.push(`[${getTimestamp()}] [SECURE] QR Code URI generated.`);

    res.json({
      success: true,
      qrCode: qrCodeUrl,
      secret: secret.base32,
      serverLogs: logs
    });
  } catch (error) {
    logs.push(`[${getTimestamp()}] [DANGER] Error generating 2FA configurations: ${error.message}`);
    res.status(500).json({ success: false, message: 'Failed to generate 2FA settings.', serverLogs: logs });
  }
});

// 5. CONFIRM AND ENABLE 2FA (dashboard)
app.post('/api/enable-2fa', requireAuth, async (req, res) => {
  const { code, csrfToken } = req.body;
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] Enabling 2FA verification.`);

  if (!validateCsrfToken(req, csrfToken)) {
    logs.push(`[${getTimestamp()}] [DANGER] CSRF validation failed! Blocked 2FA activation.`);
    return res.status(403).json({ success: false, message: 'Invalid CSRF token.', serverLogs: logs });
  }

  const tempSecret = req.session.temp_2fa_secret;
  if (!tempSecret) {
    logs.push(`[${getTimestamp()}] [WARN] Activation failed: No setup sequence found in session.`);
    return res.status(400).json({ success: false, message: 'Generate 2FA secret first.', serverLogs: logs });
  }

  const verified = speakeasy.totp.verify({
    secret: tempSecret,
    encoding: 'base32',
    token: code,
    window: 1
  });

  if (!verified) {
    logs.push(`[${getTimestamp()}] [WARN] Activation failed: Invalid verification code.`);
    return res.status(400).json({ success: false, message: 'Invalid code. Verify and retry.', serverLogs: logs });
  }

  try {
    await db.update2FASecret(req.session.userId, tempSecret);
    await db.enable2FA(req.session.userId);
    delete req.session.temp_2fa_secret;
    logs.push(`[${getTimestamp()}] [SUCCESS] 2FA is now ENABLED in the DB for user ID: ${req.session.userId}`);
    res.json({ success: true, message: '2FA enabled successfully!', serverLogs: logs });
  } catch (error) {
    logs.push(`[${getTimestamp()}] [DANGER] DB Error: ${error.message}`);
    res.status(500).json({ success: false, message: 'Database save failed.', serverLogs: logs });
  }
});

// 6. DISABLE 2FA (dashboard)
app.post('/api/disable-2fa', requireAuth, async (req, res) => {
  const { code, csrfToken } = req.body;
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] Disabling 2FA request received.`);

  if (!validateCsrfToken(req, csrfToken)) {
    logs.push(`[${getTimestamp()}] [DANGER] CSRF validation failed! Blocked 2FA deactivation.`);
    return res.status(403).json({ success: false, message: 'Invalid CSRF token.', serverLogs: logs });
  }

  try {
    const sqlite3 = require('sqlite3').verbose();
    const dbPath = path.join(__dirname, 'auth.db');
    const localDb = new sqlite3.Database(dbPath);

    localDb.get('SELECT * FROM users WHERE id = ?', [req.session.userId], async (err, userRow) => {
      localDb.close();
      if (err || !userRow) {
        logs.push(`[${getTimestamp()}] [DANGER] Error finding user in database.`);
        return res.status(500).json({ success: false, message: 'User database query failed.', serverLogs: logs });
      }

      const verified = speakeasy.totp.verify({
        secret: userRow.two_factor_secret,
        encoding: 'base32',
        token: code,
        window: 1
      });

      if (!verified) {
        logs.push(`[${getTimestamp()}] [WARN] Deactivation failed: Invalid verification code.`);
        return res.status(400).json({ success: false, message: 'Invalid code. Verify and retry.', serverLogs: logs });
      }

      await db.disable2FA(req.session.userId);
      logs.push(`[${getTimestamp()}] [SUCCESS] 2FA is now DISABLED in the DB for user ID: ${req.session.userId}`);
      res.json({ success: true, message: '2FA disabled successfully.', serverLogs: logs });
    });
  } catch (error) {
    logs.push(`[${getTimestamp()}] [DANGER] Disable 2FA error: ${error.message}`);
    res.status(500).json({ success: false, message: 'Failed to disable 2FA.', serverLogs: logs });
  }
});

// 7. DASHBOARD DATA
app.get('/api/dashboard', requireAuth, (req, res) => {
  const logs = [];
  logs.push(`[${getTimestamp()}] [AUDIT] Fetching dashboard details for: ${req.session.email}`);

  // Fetch full user data to verify 2FA status
  const sqlite3 = require('sqlite3').verbose();
  const dbPath = path.join(__dirname, 'auth.db');
  const localDb = new sqlite3.Database(dbPath);

  localDb.get('SELECT email, two_factor_enabled FROM users WHERE id = ?', [req.session.userId], (err, row) => {
    localDb.close();
    if (err || !row) {
      logs.push(`[${getTimestamp()}] [WARN] Failed to verify user database record.`);
      return res.status(500).json({ success: false, message: 'DB Error.', serverLogs: logs });
    }

    logs.push(`[${getTimestamp()}] [SUCCESS] Session verified. Token state valid.`);
    
    // Return mock display stats of session headers for educational purposes
    res.json({
      success: true,
      email: row.email,
      twoFactorEnabled: !!row.two_factor_enabled,
      sessionDetails: {
        sessionId: req.sessionID,
        cookie: req.session.cookie,
        csrfToken: req.session.csrfToken
      },
      headers: {
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'x-xss-protection': '1; mode=block',
        'content-security-policy': "default-src 'self'..."
      },
      serverLogs: logs
    });
  });
});

// 8. LOGOUT
app.post('/api/logout', (req, res) => {
  const logs = [];
  const user = req.session ? req.session.email : 'unknown';
  logs.push(`[${getTimestamp()}] [AUDIT] Logout request for user: ${user}`);

  if (req.session) {
    req.session.destroy((err) => {
      if (err) {
        logs.push(`[${getTimestamp()}] [DANGER] Session destroy failure: ${err.message}`);
        return res.status(500).json({ success: false, message: 'Failed to logout.', serverLogs: logs });
      }
      res.clearCookie('shield.sid');
      logs.push(`[${getTimestamp()}] [SUCCESS] Session destroyed. Cookie cleared.`);
      res.json({ success: true, message: 'Logged out successfully.', serverLogs: logs });
    });
  } else {
    logs.push(`[${getTimestamp()}] [INFO] No active session to destroy.`);
    res.json({ success: true, message: 'Logged out.', serverLogs: logs });
  }
});

// Start the Server
app.listen(PORT, () => {
  console.log(`===================================================`);
  console.log(`  SHIELD AUTHENTICATION ENGINE RUNNING ON PORT ${PORT}`);
  console.log(`  Access URL: http://localhost:${PORT}`);
  console.log(`===================================================`);
});
