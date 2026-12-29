const express = require('express');
const router = express.Router();
const paymentService = require('../services/payment');

// POST /api/webhook/payment - Payment webhook with signature verification
router.post('/payment', async (req, res, next) => {
  try {
    const signature = req.headers['x-payment-signature'];
    const timestamp = req.headers['x-payment-timestamp'];

    // Validate required headers
    if (!signature || !timestamp) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Missing signature or timestamp headers'
      });
    }

    // Verify signature
    const payload = JSON.stringify(req.body);
    if (!paymentService.verifyWebhookSignature(payload, signature, timestamp)) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid signature'
      });
    }

    // Verify timestamp (prevent replay attacks - allow 5 minute window)
    const now = Math.floor(Date.now() / 1000);
    const timestampDiff = now - parseInt(timestamp);
    if (Math.abs(timestampDiff) > 300) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Timestamp expired'
      });
    }

    const { referenceId, userId, grossAmount, gameId, gameSessionId, metadata } = req.body;

    // Validate required fields
    if (!referenceId || !userId || grossAmount === undefined) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Missing required fields: referenceId, userId, or grossAmount'
      });
    }

    // Check for duplicate (idempotency)
    const idempotencyCheck = await paymentService.isIdempotent(referenceId);
    
    if (idempotencyCheck.isDuplicate) {
      return res.status(200).json({
        message: 'Duplicate request processed',
        transaction: idempotencyCheck.transaction
      });
    }

    // Calculate commission (5% GGR)
    const commissionAmount = paymentService.calculateCommission(grossAmount);

    // Create transaction record
    const transaction = await paymentService.createTransaction({
      userId,
      referenceId,
      grossAmount,
      commissionAmount: parseFloat(commissionAmount),
      transactionType: req.body.transactionType || 'bet',
      gameId,
      gameSessionId,
      metadata
    });

    // Log for audit
    require('../utils/logger').info({
      event: 'payment_webhook_processed',
      referenceId,
      userId,
      grossAmount,
      commissionAmount,
      netAmount: grossAmount - commissionAmount
    });

    res.status(201).json({
      message: 'Payment processed successfully',
      transaction
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/webhook/status - Health check for webhook
router.get('/status', (req, res) => {
  res.json({
    status: 'ok',
    service: 'payment-webhook'
  });
});

module.exports = router;
