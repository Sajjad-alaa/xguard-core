-- XGuard continuous device posture: per-policy scan settings and quarantine.
--
-- scan_interval is in minutes (1, 5 or 15). grace_reports is how many consecutive reports a
-- connected device may miss before it counts as non-compliant ("posture reports stopped").
-- action is what Core does when a connected device stops complying.
CREATE TYPE posture_action AS ENUM ('alert', 'disconnect', 'quarantine');

-- Existing policies keep their behaviour (no disconnects by the new checks) until an admin
-- picks an action: they get 'alert'. New policies default to 'disconnect'.
ALTER TABLE device_posture
    ADD COLUMN scan_interval integer NOT NULL DEFAULT 5
        CONSTRAINT device_posture_scan_interval_choice CHECK (scan_interval IN (1, 5, 15)),
    ADD COLUMN grace_reports integer NOT NULL DEFAULT 2
        CONSTRAINT device_posture_grace_reports_range CHECK (grace_reports BETWEEN 1 AND 10),
    ADD COLUMN action posture_action NOT NULL DEFAULT 'alert';
ALTER TABLE device_posture ALTER COLUMN action SET DEFAULT 'disconnect';

-- Devices refused new connections to a location until they send a compliant posture report
-- (or an admin releases them). Written only when the state changes.
CREATE TABLE device_posture_quarantine (
    device_id     bigint NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    location_id   bigint NOT NULL REFERENCES wireguard_network(id) ON DELETE CASCADE,
    since         timestamp without time zone NOT NULL,
    failed_checks text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (device_id, location_id)
);
CREATE INDEX device_posture_quarantine_location_id_idx ON device_posture_quarantine (location_id);
