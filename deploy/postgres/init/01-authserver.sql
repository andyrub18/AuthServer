-- Runs once, when the PostgreSQL container starts with an empty data directory. For local runs only: the password is public.
-- In production, create the same role with a password of your own.
-- AuthServer's role must not be a superuser or have BYPASSRLS: row-level security, half of tenant isolation,
-- wouldn't apply to it, and the server refuses to start (ADR-0001). It owns its database and the tables it migrates;
-- forced row-level security applies to the owner too.
CREATE ROLE authserver LOGIN PASSWORD 'authserver' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE DATABASE authserver OWNER authserver;
