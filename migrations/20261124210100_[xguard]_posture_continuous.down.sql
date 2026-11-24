DROP TABLE device_posture_quarantine;
ALTER TABLE device_posture
    DROP COLUMN action,
    DROP COLUMN grace_reports,
    DROP COLUMN scan_interval;
DROP TYPE posture_action;
