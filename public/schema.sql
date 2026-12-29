-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Users table
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash BYTEA NOT NULL, -- stores bcrypt hash (60 chars)
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    phone VARCHAR(20),
    is_email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1-click registration function (idempotent)
CREATE OR REPLACE FUNCTION register_user_1click(
    p_email VARCHAR,
    p_password TEXT,
    p_first_name VARCHAR DEFAULT NULL,
    p_last_name VARCHAR DEFAULT NULL,
    p_phone VARCHAR DEFAULT NULL
)
RETURNS TABLE (
    user_id UUID,
    email VARCHAR,
    message TEXT
) AS $$
DECLARE
    v_user_id UUID;
    v_password_hash BYTEA;
BEGIN
    -- Validate email format
    IF p_email IS NULL OR p_email = '' OR p_email NOT LIKE '%_@_%._%' THEN
        RAISE EXCEPTION 'Invalid email format';
    END IF;

    -- Hash password securely (bcrypt with cost factor 12)
    v_password_hash := crypt(p_password, gen_salt('bf', 12));

    -- Insert or return existing user (idempotent registration)
    INSERT INTO users (email, password_hash, first_name, last_name, phone)
    VALUES (p_email, v_password_hash, p_first_name, p_last_name, p_phone)
    ON CONFLICT (email) DO UPDATE
        SET 
            updated_at = NOW(),
            is_active = TRUE,
            -- Only update non-null values to preserve existing data
            first_name = COALESCE(p_first_name, users.first_name),
            last_name = COALESCE(p_last_name, users.last_name),
            phone = COALESCE(p_phone, users.phone)
    RETURNING users.id, users.email INTO v_user_id, p_email;

    RETURN QUERY SELECT v_user_id, p_email, 'User registered/updated successfully'::TEXT;
EXCEPTION
    WHEN OTHERS THEN
        RAISE EXCEPTION 'Registration failed: %', SQLERRM;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Transactions table
CREATE TABLE transactions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    transaction_type VARCHAR(20) NOT NULL CHECK (transaction_type IN ('deposit', 'withdrawal', 'bet', 'win', 'commission')),
    amount NUMERIC(18, 2) NOT NULL CHECK (amount >= 0),
    gross_amount NUMERIC(18, 2) NOT NULL CHECK (gross_amount >= 0),
    commission_rate NUMERIC(5, 2) NOT NULL DEFAULT 5.00, -- 5% GGR
    commission_amount NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    game_id UUID,
    game_session_id UUID,
    reference_id VARCHAR(255) NOT NULL UNIQUE, -- External transaction ID for idempotency
    status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'failed', 'reversed')),
    metadata JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for performance
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_created_at ON users(created_at);
CREATE INDEX idx_transactions_user_id ON transactions(user_id);
CREATE INDEX idx_transactions_reference_id ON transactions(reference_id);
CREATE INDEX idx_transactions_status ON transactions(status);
CREATE INDEX idx_transactions_created_at ON transactions(created_at);
CREATE INDEX idx_transactions_type ON transactions(transaction_type);

-- Automatic updated_at trigger
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_users_updated_at
BEFORE UPDATE ON users
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

-- Grant permissions (for production use)
-- REVOKE ALL ON SCHEMA public FROM public;
-- GRANT CONNECT ON DATABASE your_db TO app_user;
-- GRANT USAGE ON SCHEMA public TO app_user;
-- GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO app_user;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_user;
/src
├── config/
│   ├── db.js
│   └── env.js
├── middleware/
│   ├── auth.js
│   ├── error.js
│   └── ssl.js
├── routes/
│   ├── auth.js
│   ├── webhook.js
│   └── index.js
├── services/
│   ├── jwt.js
│   ├── password.js
│   └── payment.js
├── utils/
│   └── logger.js
└── server.js
