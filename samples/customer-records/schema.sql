-- The sample's own table (PostgreSQL), loaded once by the database administrator after the
-- library's reference schema. Each protected field keeps the stored form the library returns
-- (JSON: ciphertext, signature, key label and version, and for a per-person key its identifier),
-- and a searchable field also keeps its blind index in its own indexed column.
CREATE SCHEMA customer_records;

CREATE TABLE customer_records.customers (
  customer_id   uuid PRIMARY KEY,                 -- the application's id, also the data subject
  org_id        uuid NOT NULL,                    -- the tenant
  display_name  varchar(200) NOT NULL,
  email         jsonb,                            -- protected, per-person key (erasable)
  email_bi      varchar(150) COLLATE "C",         -- blind index of the email, for search
  tax_id        jsonb,                            -- protected, per-person key (kept for AML)
  row_version   bigint NOT NULL DEFAULT 1,
  created_at    timestamptz NOT NULL DEFAULT now(),
  erased_at     timestamptz                       -- set when the person's erasure was requested
);
CREATE INDEX idx_customers_email_bi ON customer_records.customers (org_id, email_bi);

-- The service's database user is a member of this role (see README).
CREATE ROLE customer_records_app NOLOGIN;
GRANT USAGE ON SCHEMA customer_records TO customer_records_app;
GRANT SELECT, INSERT, UPDATE ON customer_records.customers TO customer_records_app;
