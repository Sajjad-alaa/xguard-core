-- Attach posture policies to firewall Allow rules and persist per-(device, posture) compliance.

CREATE TABLE IF NOT EXISTS firewall_rule_posture (
    rule_id bigint NOT NULL REFERENCES firewall_rule(id) ON DELETE CASCADE,
    posture_id bigint NOT NULL REFERENCES device_posture(id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, posture_id)
);

CREATE INDEX IF NOT EXISTS firewall_rule_posture_posture_id_idx
    ON firewall_rule_posture (posture_id);

CREATE TABLE IF NOT EXISTS device_posture_policy_status (
    device_id bigint NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    posture_id bigint NOT NULL REFERENCES device_posture(id) ON DELETE CASCADE,
    compliant boolean NOT NULL,
    failed_checks text[] NOT NULL DEFAULT '{}',
    evaluated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, posture_id)
);

CREATE INDEX IF NOT EXISTS device_posture_policy_status_posture_compliant_idx
    ON device_posture_policy_status (posture_id, device_id)
    WHERE compliant = TRUE;
