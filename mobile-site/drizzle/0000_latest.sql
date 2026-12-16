CREATE TABLE IF NOT EXISTS latest (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  payload TEXT NOT NULL CHECK (json_valid(payload))
);
