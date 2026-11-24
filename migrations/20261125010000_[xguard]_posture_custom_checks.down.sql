ALTER TABLE device_posture_snapshot DROP CONSTRAINT device_posture_snapshot_facts_check;
ALTER TABLE device_posture_snapshot
    ADD CONSTRAINT device_posture_snapshot_facts_check
        CHECK (octet_length(facts::text) <= 16384);

ALTER TABLE device_posture_os_rule
    DROP CONSTRAINT IF EXISTS device_posture_os_rule_custom_groups_check,
    DROP CONSTRAINT IF EXISTS device_posture_os_rule_defender_sig_age_check,
    DROP CONSTRAINT IF EXISTS device_posture_os_rule_edr_match_mode_check,
    DROP CONSTRAINT IF EXISTS device_posture_os_rule_required_edr_agents_limit,
    DROP COLUMN IF EXISTS custom_check_groups,
    DROP COLUMN IF EXISTS defender_signature_max_age_days,
    DROP COLUMN IF EXISTS defender_realtime_required,
    DROP COLUMN IF EXISTS windows_security_center_required,
    DROP COLUMN IF EXISTS edr_match_mode,
    ADD CONSTRAINT device_posture_os_rule_required_edr_agents_limit
        CHECK (cardinality(required_edr_agents) <= 16);
