-- For run.sh and CI only: the sample's role, given to the test user the application runs as
-- (pqca_rt, from rust/ci/postgres-test-users.sql).
GRANT customer_records_app TO pqca_rt;
