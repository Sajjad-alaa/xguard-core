-- XGuard Geo-IP device posture rules and singleton uploaded MaxMind MMDB store.

ALTER TABLE device_posture
    ADD COLUMN geo_allowed_countries text[] NOT NULL DEFAULT '{}',
    ADD COLUMN geo_blocked_countries text[] NOT NULL DEFAULT '{}',
    ADD COLUMN geo_allowed_regions text[] NOT NULL DEFAULT '{}',
    ADD COLUMN geo_blocked_regions text[] NOT NULL DEFAULT '{}',
    ADD COLUMN geo_allow_private_ips boolean NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT device_posture_geo_allowed_countries_limit
        CHECK (cardinality(geo_allowed_countries) <= 250),
    ADD CONSTRAINT device_posture_geo_blocked_countries_limit
        CHECK (cardinality(geo_blocked_countries) <= 250),
    ADD CONSTRAINT device_posture_geo_allowed_regions_limit
        CHECK (cardinality(geo_allowed_regions) <= 500),
    ADD CONSTRAINT device_posture_geo_blocked_regions_limit
        CHECK (cardinality(geo_blocked_regions) <= 500);

CREATE TABLE IF NOT EXISTS geoip_database (
    id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    filename text NOT NULL,
    database_type text NOT NULL,
    has_subdivisions boolean NOT NULL DEFAULT FALSE,
    build_epoch bigint,
    size_bytes bigint NOT NULL,
    sha256 text NOT NULL,
    mmdb_bytes bytea NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now()
);
