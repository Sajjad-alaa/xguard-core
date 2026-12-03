-- Runs before 20261125130000 (device_pubkey_unique) on databases that have not applied it yet,
-- and harmlessly after it on those that have (sqlx applies missing migrations by version).
--
-- 20261125130000 renames duplicate keys to 'DUPLICATE-<id>' and the shared placeholder to
-- 'NOT_CONFIGURED-<id>', then adds a unique constraint. A device whose stored "key" already was
-- such a value for another id (garbage, never a valid WireGuard key: those are 44-character
-- base64) collided with the generated one and aborted the migration. Give each of those a
-- value that cannot collide; they could never connect with it anyway.
UPDATE device
SET wireguard_pubkey = 'INVALID-' || id || '-' || substr(md5(random()::text || id::text), 1, 12),
    configured = false
WHERE wireguard_pubkey ~ '^(DUPLICATE|NOT_CONFIGURED|INVALID)-'
  AND wireguard_pubkey <> 'DUPLICATE-' || id
  AND wireguard_pubkey <> 'NOT_CONFIGURED-' || id
  AND wireguard_pubkey !~ ('^INVALID-' || id || '-[0-9a-f]{12}$');
