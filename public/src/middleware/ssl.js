const sslEnforcement = (req, res, next) => {
  if (req.protocol !== 'https' && process.env.NODE_ENV === 'production') {
    return res.status(400).json({
      error: 'SSL required',
      message: 'All requests must be made over HTTPS in production'
    });
  }
  next();
};

module.exports = sslEnforcement;
