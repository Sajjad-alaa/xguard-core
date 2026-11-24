-- Hardware-bound device identity (Wave B): P-256 non-exportable keys and policy requirement.

CREATE TYPE hardware_key_backing AS ENUM (
    'software',
    'tee',
    'tpm',
    'secure_enclave',
    'strongbox'
);

CREATE TYPE hardware_key_attestation_status AS ENUM (
    'reported',
    'verified',
    'failed'
);

CREATE TABLE device_hardware_key (
    device_id BIGINT PRIMARY KEY REFERENCES device(id) ON DELETE CASCADE,
    public_key_spki BYTEA NOT NULL CHECK (octet_length(public_key_spki) BETWEEN 64 AND 256),
    fingerprint VARCHAR(64) NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    backing hardware_key_backing NOT NULL,
    attestation_status hardware_key_attestation_status NOT NULL DEFAULT 'reported',
    attestation_format VARCHAR(32),
    attestation_details JSONB,
    registered_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    last_verified_at TIMESTAMP,
    revoked_at TIMESTAMP,
    revoked_by BIGINT REFERENCES "user"(id) ON DELETE SET NULL
);

CREATE INDEX idx_device_hardware_key_fingerprint
    ON device_hardware_key (fingerprint);

ALTER TABLE device_posture_os_rule
    ADD COLUMN hardware_key_min_backing hardware_key_backing
    CHECK (hardware_key_min_backing IS NULL OR hardware_key_min_backing <> 'software');
