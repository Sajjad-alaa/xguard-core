-- A per-account login throttle bucket, alongside the per-(address, account) one.
ALTER TYPE throttle_scope ADD VALUE IF NOT EXISTS 'web_login_account';
