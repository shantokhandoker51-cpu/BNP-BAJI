require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const crypto = require('crypto');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// --- MIDDLEWARE & SSL ENFORCEMENT ---
app.use(helmet());
app.use(cors({ origin: process.env.FRONTEND_URL || '*' }));

// Enforce HTTPS in production
app.use((req, res, next) => {
  if (process.env.NODE_ENV === 'production' && req.headers['x-forwarded-proto'] !== 'https') {
    return res.redirect(`https://${req.headers.host}${req.url}`);
  }
  next();
});

// Capture raw body for webhook signature verification while parsing JSON
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

// --- AUTH MIDDLEWARE ---
const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access denied' });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (err) {
    res.status(403).json({ error: 'Invalid or expired token' });
  }
};

const requireAdmin = (req, res, next) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
};

// --- 1. AUTHENTICATION ENDPOINTS ---

// Standard Sign Up
app.post('/api/auth/register', async (req, res) => {
  const { name, email, phone, password } = req.body;
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (name, email, phone, password_hash) 
       VALUES ($1, $2, $3, $4) RETURNING id, name, email, phone, balance, role`,
      [name, email || null, phone || null, hash]
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ user, token });
  } catch (err) {
    res.status(400).json({ error: 'User already exists or invalid data' });
  }
});

// 1-Click Registration Logic
app.post('/api/auth/one-click', async (req, res) => {
  try {
    const randomSuffix = crypto.randomBytes(3).toString('hex').toUpperCase();
    const generatedId = `BMP_${randomSuffix}`;
    const rawPassword = crypto.randomBytes(4).toString('hex'); // 8-char password
    const hash = await bcrypt.hash(rawPassword, 12);

    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash) 
       VALUES ($1, $2, $3) RETURNING id, name, balance, role`,
      [generatedId, `${generatedId.toLowerCase()}@bmpbaji.local`, hash]
    );

    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });

    // Return raw credentials ONCE so the user can save/download them
    res.status(201).json({
      message: 'Save these credentials immediately',
      credentials: { username: generatedId, password: rawPassword },
      user,
      token
    });
  } catch (err) {
    res.status(500).json({ error: '1-Click registration failed' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  const { identifier, password } = req.body; // identifier = email, phone, or 1-click username
  try {
    const result = await pool.query(
      `SELECT * FROM users WHERE email = $1 OR phone = $1 OR name = $1`,
      [identifier]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    delete user.password_hash;
    res.json({ user, token });
  } catch (err) {
    res.status(500).json({ error: 'Login error' });
  }
});

// --- 2. WALLET & TRANSACTION ENDPOINTS ---

// Balance Check
app.get('/api/wallet/balance', authenticate, async (req, res) => {
  const result = await pool.query('SELECT balance FROM users WHERE id = $1', [req.user.id]);
  res.json({ balance: result.rows[0]?.balance || '0.00' });
});

// Initiate Deposit
app.post('/api/wallet/deposit', authenticate, async (req, res) => {
  const { amount, gateway } = req.body;
  const trxId = `DEP_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

  await pool.query(
    `INSERT INTO transactions (trx_id, user_id, type, amount, status, gateway_info)
     VALUES ($1, $2, 'deposit', $3, 'pending', $4)`,
    [trxId, req.user.id, amount, JSON.stringify({ gateway })]
  );

  // Return transaction ID to pass to payment gateway checkout
  res.json({ trx_id: trxId, status: 'pending', message: 'Proceed to payment gateway' });
});

// Request Withdrawal (Locks funds immediately)
app.post('/api/wallet/withdraw', authenticate, async (req, res) => {
  const { amount, walletNumber, method } = req.body;
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const userRes = await client.query('SELECT balance FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    const currentBalance = parseFloat(userRes.rows[0].balance);

    if (currentBalance < parseFloat(amount)) {
      throw new Error('Insufficient balance');
    }

    // Deduct balance immediately to prevent double-spending
    await client.query('UPDATE users SET balance = balance - $1 WHERE id = $2', [amount, req.user.id]);

    const trxId = `WDR_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    await client.query(
      `INSERT INTO transactions (trx_id, user_id, type, amount, status, gateway_info)
       VALUES ($1, $2, 'withdraw', $3, 'pending', $4)`,
      [trxId, req.user.id, amount, JSON.stringify({ method, walletNumber })]
    );

    await client.query('COMMIT');
    res.json({ trx_id: trxId, status: 'pending', message: 'Withdrawal queued for admin review' });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: err.message });
  } finally {
    client.release();
  }
});

// --- 3. PAYMENT GATEWAY WEBHOOK (HMAC + IDEMPOTENCY) ---
app.post('/api/webhooks/payment', async (req, res) => {
  const signature = req.headers['x-gateway-signature'];
  const expectedSig = crypto
    .createHmac('sha256', process.env.WEBHOOK_SECRET)
    .update(req.rawBody)
    .digest('hex');

  // 1. Verify HMAC Signature
  if (!signature || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig))) {
    return res.status(401).json({ error: 'Invalid webhook signature' });
  }

  const { trx_id, status, gateway_trx_id } = req.body;
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    // 2. Idempotency Check: Lock row and check if already processed
    const trxRes = await client.query(
      'SELECT * FROM transactions WHERE trx_id = $1 FOR UPDATE',
      [trx_id]
    );

    if (trxRes.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Transaction not found' });
    }

    const trx = trxRes.rows[0];
    if (trx.status !== 'pending') {
      await client.query('ROLLBACK');
      return res.status(200).json({ message: 'Already processed (Idempotent)' });
    }

    // 3. Update Transaction & Credit Balance if successful
    if (status === 'success') {
      await client.query(
        `UPDATE transactions SET status = 'completed', gateway_info = gateway_info || $1 WHERE trx_id = $2`,
        [JSON.stringify({ gateway_trx_id }), trx_id]
      );
      await client.query(
        'UPDATE users SET balance = balance + $1 WHERE id = $2',
        [trx.amount, trx.user_id]
      );
    } else {
      await client.query(`UPDATE transactions SET status = 'failed' WHERE trx_id = $1`, [trx_id]);
    }

    await client.query('COMMIT');
    res.status(200).json({ received: true });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'Webhook processing failed' });
  } finally {
    client.release();
  }
});

// --- 4. ADMIN REVIEW & 5% GGR COMMISSION ---

// Admin Approve/Reject Withdrawal
app.post('/api/admin/withdraw/review', authenticate, requireAdmin, async (req, res) => {
  const { trx_id, action } = req.body; // action: 'approve' or 'reject'
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const trxRes = await client.query('SELECT * FROM transactions WHERE trx_id = $1 FOR UPDATE', [trx_id]);
    const trx = trxRes.rows[0];

    if (!trx || trx.status !== 'pending' || trx.type !== 'withdraw') {
      throw new Error('Invalid pending withdrawal');
    }

    if (action === 'approve') {
      await client.query(`UPDATE transactions SET status = 'completed' WHERE trx_id = $1`, [trx_id]);
    } else if (action === 'reject') {
      // Refund locked balance back to user
      await client.query(`UPDATE transactions SET status = 'rejected' WHERE trx_id = $1`, [trx_id]);
      await client.query('UPDATE users SET balance = balance + $1 WHERE id = $2', [trx.amount, trx.user_id]);
    }

    await client.query('COMMIT');
    res.json({ trx_id, status: action === 'approve' ? 'completed' : 'rejected' });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: err.message });
  } finally {
    client.release();
  }
});

// Calculate 5% GGR Commission
app.get('/api/admin/ggr-report', authenticate, requireAdmin, async (req, res) => {
  const { startDate, endDate } = req.query;
  try {
    const result = await pool.query(
      `SELECT 
         COALESCE(SUM(CASE WHEN type = 'bet' AND status = 'completed' THEN amount ELSE 0 END), 0) AS total_bets,
         COALESCE(SUM(CASE WHEN type = 'win' AND status = 'completed' THEN amount ELSE 0 END), 0) AS total_wins
       FROM transactions
       WHERE created_at BETWEEN $1 AND $2`,
