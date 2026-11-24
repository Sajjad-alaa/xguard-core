-- XGuard custom posture checks, AV/EDR detection modes, and Windows AV status.

ALTER TABLE device_posture_os_rule
    DROP CONSTRAINT IF EXISTS device_posture_os_rule_required_edr_agents_limit,
    ADD COLUMN edr_match_mode text NOT NULL DEFAULT 'all',
    ADD COLUMN windows_security_center_required boolean NOT NULL DEFAULT FALSE,
    ADD COLUMN defender_realtime_required boolean NOT NULL DEFAULT FALSE,
    ADD COLUMN defender_signature_max_age_days integer,
    ADD COLUMN custom_check_groups jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD CONSTRAINT device_posture_os_rule_required_edr_agents_limit
        CHECK (cardinality(required_edr_agents) <= 64),
    ADD CONSTRAINT device_posture_os_rule_edr_match_mode_check
        CHECK (edr_match_mode IN ('all', 'any', 'any_catalog')),
    ADD CONSTRAINT device_posture_os_rule_defender_sig_age_check
        CHECK (defender_signature_max_age_days IS NULL OR defender_signature_max_age_days BETWEEN 1 AND 3650),
    ADD CONSTRAINT device_posture_os_rule_custom_groups_check
        CHECK (jsonb_typeof(custom_check_groups) = 'array' AND jsonb_array_length(custom_check_groups) <= 10);

ALTER TABLE device_posture_snapshot DROP CONSTRAINT device_posture_snapshot_facts_check;
ALTER TABLE device_posture_snapshot
    ADD CONSTRAINT device_posture_snapshot_facts_check
        CHECK (octet_length(facts::text) <= 32768);
