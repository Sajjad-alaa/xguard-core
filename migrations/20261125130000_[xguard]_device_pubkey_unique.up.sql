-- A WireGuard public key identifies one device: gateways key peers by it and Core looks devices
-- up by it. Duplicates let one user take over or knock out another user's peer.

-- Devices that were never set up shared one placeholder; give each its own.
UPDATE device SET wireguard_pubkey = 'NOT_CONFIGURED-' || id
WHERE wireguard_pubkey = 'NOT_CONFIGURED';

-- Keep the oldest device per key. The others lose the key and must be set up again.
DO $$
DECLARE
    dup RECORD;
BEGIN
    FOR dup IN
        SELECT d.id, d.user_id, d.name, k.keep_id
        FROM device d
        JOIN (
            SELECT id, first_value(id) OVER (
                PARTITION BY wireguard_pubkey ORDER BY created, id
            ) AS keep_id
            FROM device
        ) k ON k.id = d.id
        WHERE k.id <> k.keep_id
        ORDER BY d.id
    LOOP
        RAISE WARNING 'XGuard: device % ("%", user %) had the same WireGuard public key as device %; it was marked unconfigured and must be set up again',
            dup.id, dup.name, dup.user_id, dup.keep_id;
    END LOOP;
END $$;

UPDATE device d SET configured = false, wireguard_pubkey = 'DUPLICATE-' || d.id
FROM (
    SELECT id, first_value(id) OVER (
        PARTITION BY wireguard_pubkey ORDER BY created, id
    ) AS keep_id
    FROM device
) k
WHERE d.id = k.id AND k.id <> k.keep_id;

-- The unique constraint's index replaces the plain one.
DROP INDEX IF EXISTS idx_device_wireguard_pubkey;
ALTER TABLE device ADD CONSTRAINT device_wireguard_pubkey_key UNIQUE (wireguard_pubkey);
