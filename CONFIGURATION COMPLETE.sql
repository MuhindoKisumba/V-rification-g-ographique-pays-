/* =====================================================
    VERIFICATION GEOGRAPHIQUE DES CONNEXIONS
   Détection pays + alerte si pays non autorisé
===================================================== */

-------------------------------------------------------
-- 1 Extension maxmind (si disponible)
-------------------------------------------------------

CREATE EXTENSION IF NOT EXISTS maxmind;

-------------------------------------------------------
-- 2 Fonction : obtenir le pays d’une IP
-------------------------------------------------------

CREATE OR REPLACE FUNCTION get_country_from_ip(ip TEXT)
RETURNS TEXT AS $$
DECLARE
    result JSON;
    country TEXT;
BEGIN
    IF ip IS NULL THEN
        RETURN 'UNKNOWN';
    END IF;

    result := maxmind_lookup(
        '/usr/share/GeoIP/GeoLite2-Country.mmdb',
        ip
    );

    country := result->'country'->>'iso_code';

    IF country IS NULL THEN
        RETURN 'UNKNOWN';
    END IF;

    RETURN country;
END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 3 Table pays autorisés
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS allowed_countries (
    country_code TEXT PRIMARY KEY
);

-- Exemple : Autoriser uniquement RDC
INSERT INTO allowed_countries VALUES ('CD')
ON CONFLICT DO NOTHING;

-------------------------------------------------------
-- 4 Fonction sécurité géographique
-------------------------------------------------------

CREATE OR REPLACE FUNCTION geo_security_check()
RETURNS TRIGGER AS $$
DECLARE
    ip TEXT;
    country TEXT;
    authorized BOOLEAN;
BEGIN

    ip := NEW.client_addr;
    country := get_country_from_ip(ip);

    SELECT EXISTS(
        SELECT 1 FROM allowed_countries
        WHERE country_code = country
    ) INTO authorized;

    -- Si pays non autorisé → blocage + alerte
    IF NOT authorized THEN
        
        EXECUTE format('ALTER ROLE %I NOLOGIN;', NEW.username);

        INSERT INTO security_monitor(username, tentative_count, blocked)
        VALUES (NEW.username, 999, TRUE)
        ON CONFLICT (username)
        DO UPDATE SET
            blocked = TRUE,
            last_activity = NOW();

        -- Enregistrer événement spécial
        INSERT INTO audit_log(username, action, table_name, query, client_addr)
        VALUES (
            NEW.username,
            'GEO_BLOCK',
            'SECURITY',
            'Connexion depuis pays non autorise: ' || country,
            ip
        );

    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 5 Trigger sur audit_log
-------------------------------------------------------

DROP TRIGGER IF EXISTS geo_monitor ON audit_log;

CREATE TRIGGER geo_monitor
AFTER INSERT ON audit_log
FOR EACH ROW
EXECUTE FUNCTION geo_security_check();

-------------------------------------------------------
-- 6 Test
-------------------------------------------------------

-- SELECT get_country_from_ip('8.8.8.8');
-- SELECT get_country_from_ip('196.216.10.5'); -- IP RDC exemple
