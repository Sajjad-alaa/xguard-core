-- What each gateway's firewall enforces, as the gateway last reported it.
CREATE TABLE gateway_firewall_status (
    gateway_id bigint PRIMARY KEY REFERENCES gateway (id) ON DELETE CASCADE,
    -- Revision of the XGuard policy in force; NULL when none is installed.
    applied_revision text,
    -- Revision Core last sent; NULL when the firewall is off.
    requested_revision text,
    -- Why the last attempt failed; NULL when it succeeded.
    error text,
    management_disabled boolean NOT NULL DEFAULT false,
    peers_withheld boolean NOT NULL DEFAULT false,
    reported_at timestamp without time zone NOT NULL DEFAULT now()
);
