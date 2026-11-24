ALTER TABLE device_posture_os_rule
    DROP COLUMN IF EXISTS hardware_key_min_backing;

DROP INDEX IF EXISTS idx_device_hardware_key_fingerprint;
DROP TABLE IF EXISTS device_hardware_key;
DROP TYPE IF EXISTS hardware_key_attestation_status;
DROP TYPE IF EXISTS hardware_key_backing;
