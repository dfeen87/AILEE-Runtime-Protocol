CREATE TABLE IF NOT EXISTS samples (
  slot_ms INTEGER PRIMARY KEY CHECK(slot_ms >= 0 AND slot_ms % 300000 = 0),
  record TEXT NOT NULL CHECK(length(record) <= 8192)
);
