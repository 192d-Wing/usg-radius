-- PostgreSQL schema for USG RADIUS authentication
-- This schema provides a basic structure for storing user credentials
-- and RADIUS attributes in a PostgreSQL database.

-- Create the database (run as superuser)
-- CREATE DATABASE radius;
-- CREATE USER radius WITH PASSWORD 'changeme';
-- GRANT ALL PRIVILEGES ON DATABASE radius TO radius;

-- Connect to the radius database before running the following:

-- Users table
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    notes TEXT
);

-- User attributes table (for additional RADIUS attributes)
CREATE TABLE IF NOT EXISTS user_attributes (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    attribute_type INTEGER NOT NULL,
    attribute_value TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(username, attribute_type, attribute_value)
);

-- Authentication attempts log (optional, for auditing)
CREATE TABLE IF NOT EXISTS auth_attempts (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) NOT NULL,
    source_ip INET NOT NULL,
    success BOOLEAN NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    nas_identifier VARCHAR(255),
    nas_ip_address INET
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_enabled ON users(enabled);
CREATE INDEX IF NOT EXISTS idx_user_attributes_username ON user_attributes(username);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_username ON auth_attempts(username);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_timestamp ON auth_attempts(timestamp);

-- Stored passwords: the server (postgres.password_hash = "pbkdf2") accepts only
-- PHC strings for PBKDF2-HMAC-SHA-512:
--
--   $pbkdf2-sha512$i=<iterations>,l=64$<salt>$<hash>
--
-- with 210000 <= iterations <= 10000000, a salt of at least 16 octets and a
-- derived key of at least 32 octets (64 recommended). Salt and hash are
-- standard base64 without '=' padding; the salt is decoded before use. bcrypt
-- ($2b$...), argon2, pbkdf2-sha256 and plaintext values are refused at verify
-- time (Access-Reject). Generate a hash with the Python standard library:
--
--   python3 -I -c "import hashlib,os,base64,getpass
--   b=lambda x: base64.b64encode(x).decode().rstrip('=')
--   s=os.urandom(16); k=hashlib.pbkdf2_hmac('sha512',getpass.getpass().encode(),s,210000,64)
--   print('\$pbkdf2-sha512\$i=210000,l=64\$'+b(s)+'\$'+b(k))"
--
-- tests/vectors/pbkdf2_sha512_phc_vectors.py has known-answer vectors.

-- Example test user. Password: "password123". It is inserted DISABLED so a
-- copy of this file cannot authenticate a published password; enable it only
-- in a lab (UPDATE users SET enabled = true WHERE username = 'testuser').
INSERT INTO users (username, password_hash, enabled) VALUES
    ('testuser', '$pbkdf2-sha512$i=210000,l=64$tc9qtyv6hEb2OAjhrLsYPA$BE4IGNFjIqcv4j6clASN+XinhPP/tV+4/vaLmyGjTes0jy3FwzWfQMA/GQC81u8GwIzUCtjjw2fq3T0z2JxK/w', false)
ON CONFLICT (username) DO NOTHING;

-- Example: RADIUS reply attributes for a user. attribute_value is text that
-- the server encodes by the attribute's data type; only these types are
-- accepted (anything else, an empty or unparseable value, or two different
-- values for a single-valued type is an Access-Reject):
--   integer (strict decimal, in the RFC range) 6 Service-Type, 7 Framed-Protocol, 10 Framed-Routing,
--            12 Framed-MTU, 13 Framed-Compression, 27 Session-Timeout,
--            28 Idle-Timeout, 29 Termination-Action (0/1), 85 Acct-Interim-Interval
--   IPv4 (dotted quad)       8 Framed-IP-Address, 9 Framed-IP-Netmask
--   text                     11 Filter-Id, 18 Reply-Message, 22 Framed-Route,
--                            25 Class, 88 Framed-Pool
--   tagged (tag 1 added by the server; do not include it)
--                            64 Tunnel-Type, 65 Tunnel-Medium-Type,
--                            81 Tunnel-Private-Group-ID
-- User-Name, State, EAP-Message, Message-Authenticator, Vendor-Specific and
-- every other type are refused.

INSERT INTO user_attributes (username, attribute_type, attribute_value) VALUES
    ('testuser', 6,  '2'),           -- Service-Type = Framed          (integer)
    ('testuser', 8,  '10.1.1.100'),  -- Framed-IP-Address              (dotted quad)
    ('testuser', 11, 'wifi-users'),  -- Filter-Id                      (text)
    ('testuser', 27, '3600'),        -- Session-Timeout = 1 hour       (integer)
    ('testuser', 64, '13'),          -- Tunnel-Type = VLAN             (tag 1 added)
    ('testuser', 65, '6'),           -- Tunnel-Medium-Type = IEEE-802  (tag 1 added)
    ('testuser', 81, '100')          -- Tunnel-Private-Group-ID = VLAN 100 (tag 1 added)
ON CONFLICT (username, attribute_type, attribute_value) DO NOTHING;

-- Function to update the updated_at timestamp automatically
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Trigger to automatically update updated_at
CREATE TRIGGER update_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- View for user summary (useful for admin interfaces)
CREATE OR REPLACE VIEW user_summary AS
SELECT
    u.username,
    u.enabled,
    u.created_at,
    u.updated_at,
    u.last_login,
    COUNT(ua.id) as attribute_count,
    COALESCE(
        (SELECT COUNT(*) FROM auth_attempts WHERE username = u.username AND success = true),
        0
    ) as successful_auths,
    COALESCE(
        (SELECT COUNT(*) FROM auth_attempts WHERE username = u.username AND success = false),
        0
    ) as failed_auths
FROM users u
LEFT JOIN user_attributes ua ON u.username = ua.username
GROUP BY u.username, u.enabled, u.created_at, u.updated_at, u.last_login;

-- Grant permissions to radius user
GRANT SELECT, INSERT, UPDATE ON users TO radius;
GRANT SELECT ON user_attributes TO radius;
GRANT INSERT ON auth_attempts TO radius;
GRANT SELECT ON user_summary TO radius;
GRANT USAGE, SELECT ON SEQUENCE users_id_seq TO radius;
GRANT USAGE, SELECT ON SEQUENCE user_attributes_id_seq TO radius;
GRANT USAGE, SELECT ON SEQUENCE auth_attempts_id_seq TO radius;
