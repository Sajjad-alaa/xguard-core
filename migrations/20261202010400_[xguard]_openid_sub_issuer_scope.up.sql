-- OpenID links are stored as "<issuer>\n<sub>" so equal subjects from different identity
-- providers cannot collide. Links made before that hold the bare subject; resolve_user does not
-- find them. With exactly one provider configured, scope them to its issuer (changing or
-- deleting the provider clears all links, so they belong to it). Otherwise say what happens.
DO $$
DECLARE
    legacy bigint;
    providers bigint;
    issuer text;
BEGIN
    SELECT count(*) INTO legacy FROM "user"
    WHERE openid_sub IS NOT NULL AND openid_sub <> '' AND position(E'\n' IN openid_sub) = 0;
    IF legacy = 0 THEN
        RETURN;
    END IF;
    SELECT count(*) INTO providers FROM openidprovider;
    IF providers = 1 THEN
        SELECT btrim(base_url) INTO issuer FROM openidprovider;
        IF issuer IS NOT NULL AND issuer <> '' THEN
            UPDATE "user" SET openid_sub = issuer || E'\n' || openid_sub
            WHERE openid_sub IS NOT NULL AND openid_sub <> ''
              AND position(E'\n' IN openid_sub) = 0;
            RAISE NOTICE 'XGuard: scoped % legacy OpenID link(s) to issuer %', legacy, issuer;
            RETURN;
        END IF;
    END IF;
    RAISE WARNING 'XGuard: % user(s) have a legacy OpenID link without an issuer, and no single OpenID provider is configured to attach it to. They link again on their next OpenID sign-in through their verified email address, or an admin removes the old link (openid_sub) and they sign in again.', legacy;
END $$;
