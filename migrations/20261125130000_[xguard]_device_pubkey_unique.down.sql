ALTER TABLE device DROP CONSTRAINT IF EXISTS device_wireguard_pubkey_key;
CREATE INDEX IF NOT EXISTS idx_device_wireguard_pubkey ON device (wireguard_pubkey);
