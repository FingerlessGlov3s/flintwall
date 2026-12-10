package schema

// reservedRoots are REST paths that aren't objects. An object type here would
// shadow them.
var reservedRoots = []string{
	"alarm", "audit", "candidate", "codes", "commit", "diff", "discard", "download", "events", "export", "history", "import",
	"job", "managed", "metrics", "openapi.json", "rollback", "safe-mode", "schema", "session", "status", "stream", "terminal", "validate",
}
