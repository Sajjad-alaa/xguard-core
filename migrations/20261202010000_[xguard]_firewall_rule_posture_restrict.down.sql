ALTER TABLE firewall_rule_posture
    DROP CONSTRAINT IF EXISTS firewall_rule_posture_posture_id_fkey;
ALTER TABLE firewall_rule_posture
    ADD CONSTRAINT firewall_rule_posture_posture_id_fkey
    FOREIGN KEY (posture_id) REFERENCES device_posture(id) ON DELETE CASCADE;
