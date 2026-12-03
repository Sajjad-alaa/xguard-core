-- When the user last proved a credential again in this session (step-up for MFA changes).
ALTER TABLE session ADD COLUMN reauthenticated_at TIMESTAMP;
