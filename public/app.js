// Client-side Application State
let state = {
  csrfToken: '',
  loggedIn: false,
  email: '',
  sqlProtection: true,
  twoFactorEnabled: false
};

// DOM Elements
const views = {
  login: document.getElementById('loginView'),
  register: document.getElementById('registerView'),
  verify2fa: document.getElementById('verify2faView'),
  dashboard: document.getElementById('dashboardView')
};

const labels = {
  authStatus: document.getElementById('authStatusLabel'),
  cardTitle: document.getElementById('cardTitle')
};

// Initialize Application
document.addEventListener('DOMContentLoaded', () => {
  initSession();
  setupEventListeners();
});

/**
 * Fetch Initial Session Info
 */
async function initSession() {
  try {
    const res = await fetch('/api/session-info');
    const data = await res.json();
    
    state.csrfToken = data.csrfToken;
    state.loggedIn = data.loggedIn;
    state.email = data.email;

    if (data.serverLogs) {
      appendLogs(data.serverLogs);
    }

    if (state.loggedIn) {
      logToTerminal(`[CLIENT] Active session found for: ${state.email}. Routing to dashboard.`, 'ok');
      switchView('dashboard');
      fetchDashboard();
    } else {
      logToTerminal('[CLIENT] No active session found. Security Gateway locked.', 'warn');
      switchView('login');
    }
  } catch (error) {
    logToTerminal(`[CLIENT] Session initialization failed: ${error.message}`, 'danger');
  }
}

/**
 * Set up Form Submit and Button Click Listeners
 */
function setupEventListeners() {
  // Navigation Links
  document.getElementById('linkToRegister').addEventListener('click', () => {
    switchView('register');
    logToTerminal('[CLIENT] Switched to registration registry.');
  });
  
  document.getElementById('linkToLogin').addEventListener('click', () => {
    switchView('login');
    logToTerminal('[CLIENT] Switched to authentication gate.');
  });

  document.getElementById('cancel2faLink').addEventListener('click', () => {
    switchView('login');
    logToTerminal('[CLIENT] Authenticator gateway aborted.');
  });

  // SQL Injection Protection Toggle
  const sqlToggle = document.getElementById('sqlProtectionToggle');
  sqlToggle.addEventListener('change', (e) => {
    state.sqlProtection = e.target.checked;
    const shieldIcon = document.getElementById('shieldIcon');
    if (state.sqlProtection) {
      shieldIcon.textContent = '🛡️';
      logToTerminal('[CLIENT] SQL Injection Protection: ENABLED. Parametric validation queries enforced.', 'ok');
    } else {
      shieldIcon.textContent = '⚠️';
      logToTerminal('[CLIENT] SQL Injection Protection: DISABLED. DB exposed to query injection!', 'danger');
    }
  });

  // Live Password Strength Meter
  const regPasswordInput = document.getElementById('registerPassword');
  regPasswordInput.addEventListener('input', () => {
    evaluatePasswordStrength(regPasswordInput.value);
  });

  // Forms Submission
  document.getElementById('registerForm').addEventListener('submit', handleRegisterSubmit);
  document.getElementById('loginForm').addEventListener('submit', handleLoginSubmit);
  document.getElementById('verify2faForm').addEventListener('submit', handle2faVerificationSubmit);
  
  // Dashboard Buttons
  document.getElementById('btnLogout').addEventListener('click', handleLogout);
  
  // 2FA Setup Panels
  const btnToggle2fa = document.getElementById('btnToggle2fa');
  btnToggle2fa.addEventListener('click', handle2faToggleModule);
  
  document.getElementById('btnEnable2faConfirm').addEventListener('click', handle2faEnableConfirm);
  document.getElementById('btnDisable2faConfirm').addEventListener('click', handle2faDisableConfirm);
}

// ==========================================
// VIEW ROUTING
// ==========================================
function switchView(viewName) {
  // Hide all views
  Object.values(views).forEach(view => view.classList.remove('active'));
  
  // Show target view
  views[viewName].classList.add('active');
  hideBanner();

  // Reset fields
  if (viewName === 'login') {
    document.getElementById('loginForm').reset();
    labels.authStatus.textContent = 'LOCKED';
    labels.authStatus.className = 'status-badge status-locked ml-auto';
    labels.cardTitle.textContent = 'Authentication Gate';
  } else if (viewName === 'register') {
    document.getElementById('registerForm').reset();
    evaluatePasswordStrength('');
    labels.authStatus.textContent = 'LOCKED';
    labels.authStatus.className = 'status-badge status-locked ml-auto';
    labels.cardTitle.textContent = 'Registration Portal';
  } else if (viewName === 'verify2fa') {
    document.getElementById('verify2faForm').reset();
    labels.authStatus.textContent = 'VERIFYING';
    labels.authStatus.className = 'status-badge status-checking ml-auto';
    labels.cardTitle.textContent = 'MFA Gateway';
  } else if (viewName === 'dashboard') {
    labels.authStatus.textContent = 'AUTHORIZED';
    labels.authStatus.className = 'status-badge status-verified ml-auto';
    labels.cardTitle.textContent = 'Secure Dashboard';
  }
}

// ==========================================
// HANDLERS AND LOGIC
// ==========================================

/**
 * Live password strength analyzer engine
 */
function evaluatePasswordStrength(password) {
  let score = 0;
  
  // Check conditions
  const criteria = {
    length: password.length >= 8,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    special: /[@$!%*?&]/.test(password)
  };

  // Update requirement visuals
  updateRequirementStatus('reqLength', criteria.length);
  updateRequirementStatus('reqUpper', criteria.upper);
  updateRequirementStatus('reqLower', criteria.lower);
  updateRequirementStatus('reqNumber', criteria.number);
  updateRequirementStatus('reqSpecial', criteria.special);

  // Calculate score
  if (criteria.length) score++;
  if (criteria.upper) score++;
  if (criteria.lower) score++;
  if (criteria.number) score++;
  if (criteria.special) score++;

  // Update Progress Bar
  const bar = document.getElementById('strengthBar');
  const label = document.getElementById('strengthLabel');
  
  const percentage = (score / 5) * 100;
  bar.style.width = `${percentage}%`;

  // Color mapping
  if (password.length === 0) {
    bar.style.backgroundColor = 'var(--border)';
    label.innerHTML = 'Empty';
    document.getElementById('btnRegisterSubmit').disabled = true;
  } else if (score <= 2) {
    bar.style.backgroundColor = 'var(--danger)';
    label.innerHTML = `<span style="color: var(--danger)">Weak (${score}/5)</span>`;
    document.getElementById('btnRegisterSubmit').disabled = true;
  } else if (score <= 4) {
    bar.style.backgroundColor = 'var(--warn)';
    label.innerHTML = `<span style="color: var(--warn)">Moderate (${score}/5)</span>`;
    // Permit submitting if score is 4 (a decent policy)
    document.getElementById('btnRegisterSubmit').disabled = score < 4;
  } else {
    bar.style.backgroundColor = 'var(--accent3)';
    label.innerHTML = `<span style="color: var(--accent3)">Strong (${score}/5) [SECURE]</span>`;
    document.getElementById('btnRegisterSubmit').disabled = false;
  }
}

function updateRequirementStatus(id, isValid) {
  const el = document.getElementById(id);
  if (isValid) {
    el.classList.add('valid');
  } else {
    el.classList.remove('valid');
  }
}

/**
 * Handle Account Registration
 */
async function handleRegisterSubmit(e) {
  e.preventDefault();
  const email = document.getElementById('registerEmail').value;
  const password = document.getElementById('registerPassword').value;

  logToTerminal(`[CLIENT] Dispatching account creation request: ${email}`);
  
  try {
    const res = await fetch('/api/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, csrfToken: state.csrfToken })
    });
    
    const data = await res.json();
    appendLogs(data.serverLogs);

    if (data.success) {
      showBanner(data.message, 'success');
      logToTerminal(`[CLIENT] User successfully registered: ${email}. Routing to Login.`, 'ok');
      setTimeout(() => switchView('login'), 1500);
    } else {
      showBanner(data.message, 'error');
      logToTerminal(`[CLIENT] Registration rejected: ${data.message}`, 'danger');
    }
  } catch (error) {
    showBanner('Connection lost to registry server.', 'error');
    logToTerminal(`[CLIENT] Request failed: ${error.message}`, 'danger');
  }
}

/**
 * Handle Login Authorization
 */
async function handleLoginSubmit(e) {
  e.preventDefault();
  const email = document.getElementById('loginEmail').value;
  const password = document.getElementById('loginPassword').value;

  logToTerminal(`[CLIENT] Submitting authentication request for: ${email}`);

  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        password,
        sqlProtection: state.sqlProtection,
        csrfToken: state.csrfToken
      })
    });

    const data = await res.json();
    appendLogs(data.serverLogs);

    if (res.ok && data.success) {
      if (data.status === '2fa_required') {
        logToTerminal('[CLIENT] Multi-Factor validation query. Switched to 2FA Portal.', 'warn');
        switchView('verify2fa');
      } else {
        logToTerminal(`[CLIENT] Authentication successful for: ${email}. Establishing session.`, 'ok');
        state.loggedIn = true;
        state.email = email;
        showBanner(data.message, 'success');
        
        // Refresh token and update UI
        initSession();
      }
    } else {
      showBanner(data.message || 'Authentication failed.', 'error');
      logToTerminal(`[CLIENT] Authentication rejected: ${data.message}`, 'danger');
    }
  } catch (error) {
    showBanner('Secure gateway connection lost.', 'error');
    logToTerminal(`[CLIENT] Request failed: ${error.message}`, 'danger');
  }
}

/**
 * Handle 2FA verification submission during login
 */
async function handle2faVerificationSubmit(e) {
  e.preventDefault();
  const code = document.getElementById('totpToken').value;

  logToTerminal('[CLIENT] Submitting 2FA TOTP token for authorization.');

  try {
    const res = await fetch('/api/verify-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, csrfToken: state.csrfToken })
    });

    const data = await res.json();
    appendLogs(data.serverLogs);

    if (res.ok && data.success) {
      logToTerminal('[CLIENT] MFA Token validated. Session approved.', 'ok');
      state.loggedIn = true;
      showBanner('Authorization complete.', 'success');
      
      initSession();
    } else {
      showBanner(data.message, 'error');
      logToTerminal(`[CLIENT] MFA token verification failed: ${data.message}`, 'danger');
    }
  } catch (error) {
    showBanner('Gateway connection timeout.', 'error');
    logToTerminal(`[CLIENT] Request failed: ${error.message}`, 'danger');
  }
}

/**
 * Fetch and Populate Logged-In User Dashboard
 */
async function fetchDashboard() {
  logToTerminal('[CLIENT] Retrieving secure session configuration state.');
  
  try {
    const res = await fetch('/api/dashboard');
    if (!res.ok) {
      const data = await res.json();
      appendLogs(data.serverLogs);
      logToTerminal('[CLIENT] Dashboard retrieval denied. Returning to login.', 'danger');
      switchView('login');
      return;
    }

    const data = await res.json();
    appendLogs(data.serverLogs);

    // Populate email
    document.getElementById('dashboardUserEmail').textContent = data.email;
    
    // Populate session values
    document.getElementById('sessionIdVal').textContent = data.sessionDetails.sessionId;
    document.getElementById('sessionCsrfVal').textContent = data.sessionDetails.csrfToken;
    
    const cookie = data.sessionDetails.cookie;
    document.getElementById('sessionCookieVal').innerHTML = 
      `Path: ${cookie.path} | MaxAge: ${cookie.maxAge / 1000}s<br>` +
      `HTTPOnly: <span style="color: var(--accent3)">true</span> | ` +
      `SameSite: <span style="color: var(--accent3)">Strict</span> | ` +
      `Secure: <span style="color: var(--text-muted)">false (local dev)</span>`;

    // Populate 2FA module state
    state.twoFactorEnabled = data.twoFactorEnabled;
    const mfaLabel = document.getElementById('mfaStatusLabel');
    const mfaBtn = document.getElementById('btnToggle2fa');
    const setupBox = document.getElementById('mfaSetupBox');
    const disableBox = document.getElementById('mfaDisableBox');

    // Reset setup fields
    setupBox.style.display = 'none';
    disableBox.style.display = 'none';
    document.getElementById('mfaSetupCode').value = '';
    document.getElementById('mfaDisableCode').value = '';

    if (state.twoFactorEnabled) {
      mfaLabel.textContent = 'ACTIVE';
      mfaLabel.className = 'status-active';
      mfaBtn.textContent = 'Disable MFA';
      mfaBtn.className = 'btn-action-2fa btn-disable-2fa';
    } else {
      mfaLabel.textContent = 'INACTIVE';
      mfaLabel.className = 'status-inactive';
      mfaBtn.textContent = 'Setup MFA';
      mfaBtn.className = 'btn-action-2fa';
    }

  } catch (error) {
    logToTerminal(`[CLIENT] Failed to pull dashboard config: ${error.message}`, 'danger');
  }
}

/**
 * Handle 2FA Setup/Toggle Button Click
 */
async function handle2faToggleModule() {
  const setupBox = document.getElementById('mfaSetupBox');
  const disableBox = document.getElementById('mfaDisableBox');

  if (state.twoFactorEnabled) {
    // Show Disable Panel
    if (disableBox.style.display === 'none') {
      disableBox.style.display = 'flex';
      setupBox.style.display = 'none';
      logToTerminal('[CLIENT] Awaiting 2FA confirmation code to disable MFA.');
    } else {
      disableBox.style.display = 'none';
    }
  } else {
    // Setup sequence
    if (setupBox.style.display === 'none') {
      logToTerminal('[CLIENT] Generating TOTP secret and QR code configuration...');
      try {
        const res = await fetch('/api/setup-2fa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ csrfToken: state.csrfToken })
        });
        const data = await res.json();
        appendLogs(data.serverLogs);

        if (data.success) {
          document.getElementById('qrCodeImg').src = data.qrCode;
          document.getElementById('mfaSecretDisplay').textContent = data.secret;
          
          setupBox.style.display = 'flex';
          disableBox.style.display = 'none';
          logToTerminal('[CLIENT] TOTP setup parameters received. Secure key generated.', 'ok');
        } else {
          showBanner(data.message, 'error');
        }
      } catch (error) {
        logToTerminal(`[CLIENT] Error establishing 2FA channel: ${error.message}`, 'danger');
      }
    } else {
      setupBox.style.display = 'none';
    }
  }
}

/**
 * Confirm 2FA Registration Setup
 */
async function handle2faEnableConfirm() {
  const code = document.getElementById('mfaSetupCode').value;
  if (!code || code.length !== 6) {
    showBanner('Enter a valid 6-digit authenticator code.', 'error');
    return;
  }

  logToTerminal(`[CLIENT] Sending 2FA verification token to backend...`);

  try {
    const res = await fetch('/api/enable-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, csrfToken: state.csrfToken })
    });
    
    const data = await res.json();
    appendLogs(data.serverLogs);

    if (data.success) {
      showBanner(data.message, 'success');
      logToTerminal('[CLIENT] Multi-Factor Authentication successfully configured!', 'ok');
      fetchDashboard(); // Reload views
    } else {
      showBanner(data.message, 'error');
      logToTerminal(`[CLIENT] 2FA setup failed: ${data.message}`, 'danger');
    }
  } catch (error) {
    logToTerminal(`[CLIENT] Request failed: ${error.message}`, 'danger');
  }
}

/**
 * Confirm 2FA Deactivation Setup
 */
async function handle2faDisableConfirm() {
  const code = document.getElementById('mfaDisableCode').value;
  if (!code || code.length !== 6) {
    showBanner('Enter a valid 6-digit authenticator code.', 'error');
    return;
  }

  logToTerminal(`[CLIENT] Submitting 2FA deactivation token...`);

  try {
    const res = await fetch('/api/disable-2fa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, csrfToken: state.csrfToken })
    });

    const data = await res.json();
    appendLogs(data.serverLogs);

    if (data.success) {
      showBanner(data.message, 'success');
      logToTerminal('[CLIENT] Multi-Factor Authentication disabled.', 'warn');
      fetchDashboard();
    } else {
      showBanner(data.message, 'error');
      logToTerminal(`[CLIENT] Disable request rejected: ${data.message}`, 'danger');
    }
  } catch (error) {
    logToTerminal(`[CLIENT] Request failed: ${error.message}`, 'danger');
  }
}

/**
 * Log Out user session
 */
async function handleLogout() {
  logToTerminal('[CLIENT] Destroying secure session cookie...');
  try {
    const res = await fetch('/api/logout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });
    
    const data = await res.json();
    appendLogs(data.serverLogs);

    if (data.success) {
      state.loggedIn = false;
      state.email = '';
      logToTerminal('[CLIENT] Session invalidated. Redirecting to login portal.', 'info');
      switchView('login');
    }
  } catch (error) {
    logToTerminal(`[CLIENT] Logout error: ${error.message}`, 'danger');
  }
}

// ==========================================
// TERMINAL ENGINE
// ==========================================

function getClientTimestamp() {
  const now = new Date();
  return now.toTimeString().split(' ')[0];
}

/**
 * Print a line to the visual terminal screen
 */
function logToTerminal(message, type = 'info') {
  const term = document.getElementById('terminalOut');
  
  const line = document.createElement('div');
  line.className = 'log-line';
  
  const ts = document.createElement('span');
  ts.className = 'log-ts';
  ts.textContent = `[${getClientTimestamp()}]`;
  
  const msg = document.createElement('span');
  
  // Apply visual styling classes
  let typeClass = 'c-info';
  if (type === 'ok') typeClass = 'c-ok';
  else if (type === 'warn') typeClass = 'c-warn';
  else if (type === 'danger') typeClass = 'c-danger';
  else if (type === 'accent') typeClass = 'c-accent';
  else if (type === 'query') typeClass = 'c-query';
  
  msg.className = `log-msg ${typeClass}`;
  
  // Highlight syntax keywords
  let formattedMessage = message;
  
  // Format query logs beautifully
  if (message.includes('SELECT') || message.includes('INSERT') || message.includes('UPDATE')) {
    msg.className = 'log-msg c-query';
  }

  msg.textContent = formattedMessage;
  
  line.appendChild(ts);
  line.appendChild(msg);
  
  // Check cursor presence and keep it at the end
  const cursor = term.querySelector('.cursor');
  if (cursor) {
    cursor.remove();
  }
  
  term.appendChild(line);
  
  // Add cursor back
  const newCursor = document.createElement('span');
  newCursor.className = 'cursor';
  term.appendChild(newCursor);

  // Auto-scroll
  term.scrollTop = term.scrollHeight;
}

/**
 * Append backend server logs to visual terminal
 */
function appendLogs(logsList) {
  if (!logsList || !Array.isArray(logsList)) return;
  logsList.forEach(log => {
    // Parse log prefix inside logs to assign terminal colors
    let type = 'info';
    if (log.includes('[SUCCESS]') || log.includes('[✓]')) type = 'ok';
    else if (log.includes('[WARN]')) type = 'warn';
    else if (log.includes('[DANGER]') || log.includes('[ALERT]')) type = 'danger';
    else if (log.includes('[SECURE]')) type = 'accent';
    else if (log.includes('SELECT') || log.includes('INSERT') || log.includes('UPDATE')) type = 'query';
    
    // Strip timestamps since server logs carry their own, or let's clean them up
    // Server logs come as "[18:04:12] [SECURE] Hashing password..."
    let cleanMsg = log;
    const timeMatch = log.match(/^\[\d{2}:\d{2}:\d{2}\]\s*/);
    if (timeMatch) {
      cleanMsg = log.substring(timeMatch[0].length);
    }
    
    logToTerminal(cleanMsg, type);
  });
}

// ==========================================
// BANNER UTILITIES
// ==========================================
function showBanner(message, type = 'success') {
  const banner = document.getElementById('statusBanner');
  banner.textContent = message;
  banner.className = `banner-alert ${type}`;
  banner.style.display = 'flex';
  
  // Auto-hide error banner after 8s, success after 5s
  const duration = type === 'error' ? 8000 : 5000;
  
  // Clear any existing timer
  if (window.bannerTimer) clearTimeout(window.bannerTimer);
  window.bannerTimer = setTimeout(hideBanner, duration);
}

function hideBanner() {
  const banner = document.getElementById('statusBanner');
  banner.style.display = 'none';
  banner.textContent = '';
}
