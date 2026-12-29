const express = require('express');
const router = express.Router();
const authRoutes = require('./auth');
const webhookRoutes = require('./webhook');

router.use('/auth', authRoutes);
router.use('/webhook', webhookRoutes);

// Root endpoint
router.get('/', (req, res) => {
  res.json({
    service: 'gaming-backend',
    version: '1.0.0',
    status: 'operational'
  });
});

module.exports = router;
