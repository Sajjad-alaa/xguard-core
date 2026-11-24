-- Per-OS "require verified attestation" for the hardware-backed device key check. A key's
-- backing is what the client claims at registration; only a verified platform attestation
-- proves it. Requiring attestation needs a minimum backing on the same rule.
ALTER TABLE device_posture_os_rule
    ADD COLUMN hardware_key_attestation_required BOOLEAN,
    ADD CONSTRAINT device_posture_os_rule_attestation_needs_backing
        CHECK (hardware_key_attestation_required IS NOT TRUE
               OR hardware_key_min_backing IS NOT NULL);
