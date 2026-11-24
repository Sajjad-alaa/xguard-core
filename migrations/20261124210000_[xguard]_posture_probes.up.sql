-- XGuard enterprise posture probes.
--
-- Policy level (desktop systems): a forbidden-process watchlist and the SHA-256 thumbprints of
-- the corporate root CAs. Per system: required EDR agents, root CA, MDM enrollment (with an
-- optional expected server), client self-integrity, no debugger, IP forwarding off, an expected
-- directory domain, and Android developer options / USB debugging off.
ALTER TABLE device_posture
    ADD COLUMN forbidden_processes text[] NOT NULL DEFAULT '{}',
    ADD COLUMN trusted_root_sha256 text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT device_posture_forbidden_processes_limit
        CHECK (cardinality(forbidden_processes) <= 64),
    ADD CONSTRAINT device_posture_trusted_root_sha256_limit
        CHECK (cardinality(trusted_root_sha256) <= 16);

ALTER TABLE device_posture_os_rule
    ADD COLUMN required_edr_agents text[] NOT NULL DEFAULT '{}',
    ADD COLUMN trust_anchor_required boolean,
    ADD COLUMN mdm_enrolled_required boolean,
    ADD COLUMN mdm_server_host text,
    ADD COLUMN client_integrity_required boolean,
    ADD COLUMN no_debugger_required boolean,
    ADD COLUMN ip_forwarding_disabled_required boolean,
    ADD COLUMN ad_domain_name text,
    ADD COLUMN developer_mode_disabled_required boolean,
    ADD CONSTRAINT device_posture_os_rule_required_edr_agents_limit
        CHECK (cardinality(required_edr_agents) <= 16),
    ADD CONSTRAINT device_posture_os_rule_mdm_server_host_length
        CHECK (char_length(mdm_server_host) BETWEEN 1 AND 253),
    ADD CONSTRAINT device_posture_os_rule_ad_domain_name_length
        CHECK (char_length(ad_domain_name) BETWEEN 1 AND 253);

-- Watchlist matches, EDR agents and root CA thumbprints make the facts larger.
ALTER TABLE device_posture_snapshot DROP CONSTRAINT device_posture_snapshot_facts_check;
ALTER TABLE device_posture_snapshot
    ADD CONSTRAINT device_posture_snapshot_facts_check
        CHECK (octet_length(facts::text) <= 16384);
