DROP TABLE IF EXISTS geoip_database;

ALTER TABLE device_posture
    DROP CONSTRAINT IF EXISTS device_posture_geo_blocked_regions_limit,
    DROP CONSTRAINT IF EXISTS device_posture_geo_allowed_regions_limit,
    DROP CONSTRAINT IF EXISTS device_posture_geo_blocked_countries_limit,
    DROP CONSTRAINT IF EXISTS device_posture_geo_allowed_countries_limit,
    DROP COLUMN IF EXISTS geo_allow_private_ips,
    DROP COLUMN IF EXISTS geo_blocked_regions,
    DROP COLUMN IF EXISTS geo_allowed_regions,
    DROP COLUMN IF EXISTS geo_blocked_countries,
    DROP COLUMN IF EXISTS geo_allowed_countries;
