-- Runs first (alphabetically before schema.sql) when the postgres container
-- initialises for the first time. Enables the extension schema.sql depends
-- on for gen_random_uuid().
CREATE EXTENSION IF NOT EXISTS pgcrypto;
