#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-postgres}" <<-EOSQL
	DO \$\$
	BEGIN
		IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'aichorouter') THEN
			CREATE ROLE aichorouter LOGIN PASSWORD '${AICHOROUTER_DB_PASSWORD}';
		ELSE
			ALTER ROLE aichorouter WITH PASSWORD '${AICHOROUTER_DB_PASSWORD}';
		END IF;
		IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'outline') THEN
			CREATE ROLE outline LOGIN PASSWORD '${OUTLINE_DB_PASSWORD}';
		ELSE
			ALTER ROLE outline WITH PASSWORD '${OUTLINE_DB_PASSWORD}';
		END IF;
	END
	\$\$;
	SELECT 'CREATE DATABASE aichorouter OWNER aichorouter'
	WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'aichorouter')\gexec
	GRANT ALL PRIVILEGES ON DATABASE aichorouter TO aichorouter;
	SELECT 'CREATE DATABASE outline OWNER outline'
	WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'outline')\gexec
	GRANT ALL PRIVILEGES ON DATABASE outline TO outline;
EOSQL
