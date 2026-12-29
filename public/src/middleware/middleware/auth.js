const jwt = require('jsonwebtoken');
const config = require('../config/env');

const auth = {
  verifyToken: (req, res, next) => {
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Authorization header missing or malformed'
      });
    }

    const token = authHeader.substring(7);

    try {
      const decoded = jwt.verify(token, config.jwt.secret);
      req.user = {
        id: decoded.sub,
        email: decoded.email
      };
      next();
    } catch (err) {
      if (err.name === 'TokenExpiredError') {
        return res.status(401).json({
          error: 'Unauthorized',
          message: 'Token expired'
        });
      }
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid token'
      });
    }
  },

  generateToken: (userId, email) => {
    return jwt.sign(
      { sub: userId, email },
      config.jwt.secret,
      { expiresIn: config.jwt.expiresIn }
    );
  }
};

module.exports = auth;
