-- Run this script as the PostgreSQL superuser (postgres) to create apishield_db.
-- Example:
--   psql -U postgres -f backend/scripts/init_db.sql

CREATE DATABASE apishield_db
    WITH
    ENCODING = 'UTF8'
    TEMPLATE = template0;
