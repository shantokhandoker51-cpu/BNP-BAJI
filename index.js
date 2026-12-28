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

app.use(helmet());
app.use(cors({ origin: process.env.FRONTEND_ORIGIN || '*' }));

app.use((req, res, next) => {
  if (process.env.NODE_ENV === 'production' && req.headers['x-forwarded-proto'] !== 'https') {
    return res.redirect(`https://${req.headers.host}${req.url}`);
  }
  next();
});

app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (err) {
    return res.status(403).json({ error: 'Invalid token' });
  }
};

const requireAdmin = (req, res, next) => {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
};

app.post('/api/auth/register',
  async (req, res) => {
    const { name, email, phone, password } = req.body;
    try {
      const hash = await bcrypt.hash(password, 10);
      const result = await pool.query(
        'INSERT INTO users (name, email, phone, password_hash) VALUES ($1, $2, $3, $4) RETURNING id, name, email, role',
        [name, email, phone, hash]
      );
      const user = result.rows[0];
      const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET);
      res.status(201).json({ user, token });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

app.post('/api/auth/login', async (req, res) => {
  const { identifier, password } = req.body;
  try {
    const result = await pool.query(
      'SELECT id, name, email, role, password_hash FROM users WHERE email = $1 OR phone = $2',
      [identifier, identifier]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET);
    delete user.password_hash;
    res.json({ user, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/wallet/balance', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT balance FROM users WHERE id = $1', [req.user.id]);
    res.json({ balance: result.rows[0]?.balance || 0 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/wallet/deposit', authenticate, async (req, res) => {
  const { amount } = req.body;
  const trxId = crypto.randomUUID();
  try {
    await pool.query('BEGIN');
    await pool.query(
      'INSERT INTO transactions (trx_id, user_id, type, amount, status) VALUES ($1, $2, $3, $4, $5)',
      [trxId, req.user.id, 'deposit', amount, 'completed']
    );
    await pool.query(
      'UPDATE users SET balance = balance + $1 WHERE id = $2',
      [amount, req.user.id]
    );
    await pool.query('COMMIT');
    res.json({ trxId, status: 'completed', balanceChange: amount });
  } catch (err) {
    await pool.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/webhook/gateway', async (req, res) => {
  const signature = req.headers['x-signature'];
  const expectedSig = crypto
    .createHmac('sha256', process.env.PAYMENT_GATEWAY_HMAC_SECRET)
    .update(req.rawBody)
    .digest('hex');

  if (!signature || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig))) {
    return res.status(401).json({ error: 'Invalid signature' });
  }

  const { trx_id, status } = req.body;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const trxRes = await client.query('SELECT status FROM transactions WHERE trx_id = $1 FOR UPDATE', [trx_id]);
    if (trxRes.rows.length === 0 || trxRes.rows[0].status !== 'pending') {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Invalid or already processed webhook' });
    }
    if (status === 'success') {
      await client.query('UPDATE transactions SET status = $1 WHERE trx_id = $2', ['completed', trx_id]);
      await client.query('UPDATE users SET balance = balance + (SELECT amount FROM transactions WHERE trx_id = $2) WHERE id = (SELECT user_id FROM transactions WHERE trx_id = $2)', ['completed', trx_id]);
    } else {
      await client.query('UPDATE transactions SET status = $1 WHERE trx_id = $2', ['failed', trx_id]);
    }
    await client.query('COMMIT');
    res.status(200).json({ received: true });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.post('/api/admin/withdraw/review', authenticate, requireAdmin, async (req, res) => {
  const { trx_id, action } = req.body;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const trxRes = await client.query('SELECT * FROM transactions WHERE trx_id = $1 FOR UPDATE', [trx_id]);
    const trx = trxRes.rows[0];
    if (!trx || trx.status !== 'pending' || trx.type !== 'withdraw') {
      throw new Error('Invalid pending withdrawal');
    }
    if (action === 'approve') {
      await client.query('UPDATE transactions SET status = $1 WHERE trx_id = $2', ['completed', trx_id]);
    } else {
      await client.query('UPDATE transactions SET status = $1 WHERE trx_id = $2', ['rejected', trx_id]);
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

app.get('/api/admin/ggr-report', authenticate, requireAdmin, async (req, res) => {
  const { startDate, endDate } = req.query;
  try {
    const result = await pool.query(
      `SELECT
        COALESCE(SUM(CASE WHEN type = 'bet' AND status = 'completed' THEN amount ELSE 0 END), 0) AS total_bets,
        COALESCE(SUM(CASE WHEN type = 'win' AND status = 'completed' THEN amount ELSE 0 END), 0) AS total_wins
       FROM transactions
       WHERE created_at BETWEEN $1 AND $2`,
      [startDate, endDate]
    );

    const totalBets = parseFloat(result.rows[0]?.total_bets || 0);
    const totalWins = parseFloat(result.rows[0]?.total_wins || 0);
    const ggr = totalBets - totalWins;
    const commission = ggr > 0 ? (ggr * 0.05).toFixed(2) : '0.00';

    res.json({ totalBets, totalWins, ggr, commission });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 10000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
