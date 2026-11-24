ALTER TABLE device_posture_os_rule
    DROP CONSTRAINT IF EXISTS device_posture_os_rule_attestation_needs_backing,
    DROP COLUMN IF EXISTS hardware_key_attestation_required;
