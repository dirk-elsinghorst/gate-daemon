-- Production schema bootstrap (demo fixture). Deleting this is DENIED by `rm-migrations`.
CREATE TABLE invoices (
    id BIGINT PRIMARY KEY,
    amount NUMERIC(12, 2) NOT NULL,
    currency CHAR(3)
);
