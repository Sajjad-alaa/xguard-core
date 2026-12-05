-- The highest Apple App Attest assertion counter accepted for the device's key; every new
-- assertion must carry a larger one (replayed or cloned assertions are refused).
ALTER TABLE device_hardware_key ADD COLUMN assertion_counter BIGINT NOT NULL DEFAULT 0;
