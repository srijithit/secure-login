const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const dbPath = path.join(__dirname, 'auth.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Error connecting to SQLite database:', err);
  } else {
    console.log('Connected to SQLite database: auth.db');
  }
});

// Initialize database schema
db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      two_factor_secret TEXT DEFAULT NULL,
      two_factor_enabled INTEGER DEFAULT 0
    )
  `, (err) => {
    if (err) {
      console.error('Error creating users table:', err);
    } else {
      console.log('Users table initialized.');
    }
  });
});

/**
 * Safely fetches a user by email using parameterized query (Prepared Statement).
 * Prevents SQL Injection.
 */
function getUserByEmailSecure(email) {
  return new Promise((resolve, reject) => {
    const query = 'SELECT * FROM users WHERE email = ?';
    const auditLog = {
      query: `SELECT * FROM users WHERE email = ?`,
      params: [email],
      method: 'db.get (Parameterized)'
    };
    
    db.get(query, [email], (err, row) => {
      if (err) {
        reject({ err, auditLog });
      } else {
        resolve({ row, auditLog });
      }
    });
  });
}

/**
 * Unsafely fetches a user by email using direct string interpolation.
 * Vulnerable to SQL Injection!
 */
function getUserByEmailUnsafe(email) {
  return new Promise((resolve, reject) => {
    // VULNERABLE: Direct string concatenation allows executing arbitrary SQL commands
    const query = `SELECT * FROM users WHERE email = '${email}'`;
    const auditLog = {
      query: query,
      params: [],
      method: 'db.get (Unsafe Direct Interpolation)'
    };

    db.get(query, (err, row) => {
      if (err) {
        reject({ err, auditLog });
      } else {
        resolve({ row, auditLog });
      }
    });
  });
}

/**
 * Creates a new user in the database. Uses parameterized query.
 */
function createUser(email, passwordHash) {
  return new Promise((resolve, reject) => {
    const query = 'INSERT INTO users (email, password_hash) VALUES (?, ?)';
    const auditLog = {
      query: 'INSERT INTO users (email, password_hash) VALUES (?, ?)',
      params: [email, '[HASHED_PASSWORD]'],
      method: 'db.run (Parameterized)'
    };

    db.run(query, [email, passwordHash], function(err) {
      if (err) {
        reject({ err, auditLog });
      } else {
        resolve({ id: this.lastID, auditLog });
      }
    });
  });
}

/**
 * Updates the 2FA secret for a user.
 */
function update2FASecret(userId, secret) {
  return new Promise((resolve, reject) => {
    const query = 'UPDATE users SET two_factor_secret = ? WHERE id = ?';
    db.run(query, [secret, userId], function(err) {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

/**
 * Enables 2FA for a user.
 */
function enable2FA(userId) {
  return new Promise((resolve, reject) => {
    const query = 'UPDATE users SET two_factor_enabled = 1 WHERE id = ?';
    db.run(query, [userId], function(err) {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

/**
 * Disables 2FA for a user and clears secret.
 */
function disable2FA(userId) {
  return new Promise((resolve, reject) => {
    const query = 'UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = ?';
    db.run(query, [userId], function(err) {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

module.exports = {
  getUserByEmailSecure,
  getUserByEmailUnsafe,
  createUser,
  update2FASecret,
  enable2FA,
  disable2FA
};
