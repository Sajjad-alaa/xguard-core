-- Enum values cannot be dropped; the rows are removed and the value stays unused.
DELETE FROM throttle WHERE scope::text = 'web_login_account';
