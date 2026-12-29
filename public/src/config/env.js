const isProduction = process.env.NODE_ENV === 'production';

const config = {
  port: process.env.PORT || 3000,
  db: {
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 5432,
    database: process.env.DB_NAME || 'gaming_db',
    username: process.env.DB_USER || 'postgres',
    password: process.env.DB_PASSWORD || '',
    ssl: isProduction ? { rejectUnauthorized: false } : false
  },
  jwt: {
    secret: process.env.JWT_SECRET || 'dev-only-secret-change-in-production',
    expiresIn: '7d'
  },
  cors: {
    origin: process.env.CORS_ORIGIN || 'https://yourdomain.com',
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
  },
  webhook: {
    secret: process.env.WEBHOOK_SECRET || 'webhook-secret-change-in-production',
    timeout: 30000 // 30 seconds
  },
  logging: {
    level: isProduction ? 'info' : 'debug'
  }
};

module.exports = config;
