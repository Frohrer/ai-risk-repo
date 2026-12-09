-- community versions of technical controls
CREATE TABLE submissions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	control_id TEXT NOT NULL,
	body TEXT NOT NULL,
	author TEXT,
	status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected')),
	score INTEGER NOT NULL DEFAULT 0,
	submitter TEXT NOT NULL, -- HMAC of the submitter's IP, for rate limiting
	created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX submissions_control ON submissions (control_id, status);
CREATE INDEX submissions_submitter ON submissions (submitter, created_at);

-- one vote per voter (HMAC of IP) per submission
CREATE TABLE votes (
	submission_id INTEGER NOT NULL REFERENCES submissions (id) ON DELETE CASCADE,
	voter TEXT NOT NULL,
	value INTEGER NOT NULL CHECK (value IN (-1, 1)),
	PRIMARY KEY (submission_id, voter)
);
