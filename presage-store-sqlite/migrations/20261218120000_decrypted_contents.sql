CREATE TABLE decrypted_contents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    generation BLOB NOT NULL,
    ts INTEGER NOT NULL,
    server_ts INTEGER NOT NULL,
    sender_service_id TEXT NOT NULL,
    sender_device_id INTEGER NOT NULL,
    destination_service_id TEXT NOT NULL,
    needs_receipt BOOLEAN NOT NULL,
    unidentified_sender BOOLEAN NOT NULL,
    content_body BLOB NOT NULL,
    was_plaintext BOOLEAN NOT NULL,
    pni_verified TEXT,
    server_guid BLOB
);

CREATE INDEX decrypted_contents_generation ON decrypted_contents (generation, id);
