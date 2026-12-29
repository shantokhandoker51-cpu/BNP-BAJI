const express = require('express');
const router = express.Router();
const pool = require('../config/db');
const auth = require('../middleware/auth');
const passwordService = require('../services/password');

// POST /api/auth/register - 1-click registration with password
router.post('/register', async (req, res, next) => {
  try {
    const { email, password, firstName, lastName, phone } = req.body;

    // Input validation
    if (!email || !password) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Email and password are required'
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Password must be at least 8 characters'
      });
    }

    // Hash password
    const { salt, hash } = await passwordService.hash(password);

    // Register user using PostgreSQL function
    const result = await pool.query(
      `SELECT register_user_1click($1, $2, $3, $4, $5)`,
      [email, password, firstName || null, lastName || null, phone || null]
    );

    // Generate JWT token
    const token = auth.generateToken(result.rows[0].user_id, email);

    res.status(201).json({
      message: 'Registration successful',
      user: {
        id: result.rows[0].user_id,
        email: result.rows[0].email
      },
      token
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/auth/login
router.post('/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Email and password are required'
      });
    }

    const result = await pool.query(
      `SELECT id, email, password_hash, is_active 
       FROM users WHERE email = $1`,
      [email]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid credentials'
      });
    }

    const user = result.rows[0];

    if (!user.is_active) {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'Account is disabled'
      });
    }

    // Verify password using bcrypt (stored in password_hash column)
    const isMatch = require('bcrypt').compareSync(password, user.password_hash);

    if (!isMatch) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid credentials'
      });
    }

    const token = auth.generateToken(user.id, user.email);

    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        email: user.email
      }
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/auth/me - Get current user
router.get('/me', auth.verifyToken, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, email, first_name, last_name, phone, 
              is_email_verified, is_phone_verified, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'User not found'
      });
    }

    res.json({
      user: result.rows[0]
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
