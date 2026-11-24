ALTER TABLE device_posture_snapshot DROP CONSTRAINT device_posture_snapshot_facts_check;
DELETE FROM device_posture_snapshot WHERE octet_length(facts::text) > 4096;
ALTER TABLE device_posture_snapshot
    ADD CONSTRAINT device_posture_snapshot_facts_check
        CHECK (octet_length(facts::text) <= 4096);

ALTER TABLE device_posture_os_rule
    DROP COLUMN required_edr_agents,
    DROP COLUMN trust_anchor_required,
    DROP COLUMN mdm_enrolled_required,
    DROP COLUMN mdm_server_host,
    DROP COLUMN client_integrity_required,
    DROP COLUMN no_debugger_required,
    DROP COLUMN ip_forwarding_disabled_required,
    DROP COLUMN ad_domain_name,
    DROP COLUMN developer_mode_disabled_required;

ALTER TABLE device_posture
    DROP COLUMN forbidden_processes,
    DROP COLUMN trusted_root_sha256;
