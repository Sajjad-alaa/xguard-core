-- A posture policy that gates firewall Allow rules must not be deleted out from under them:
-- with ON DELETE CASCADE the rule lost its posture requirement and admitted every device.
-- Core refuses the delete with 409 and lists the rules; this constraint is the second guard.
ALTER TABLE firewall_rule_posture
    DROP CONSTRAINT IF EXISTS firewall_rule_posture_posture_id_fkey;
ALTER TABLE firewall_rule_posture
    ADD CONSTRAINT firewall_rule_posture_posture_id_fkey
    FOREIGN KEY (posture_id) REFERENCES device_posture(id) ON DELETE RESTRICT;
