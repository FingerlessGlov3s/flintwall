package testenv

import "os"

func writeFile(p string) error { return os.WriteFile(p, []byte("{}"), 0o600) }

func isRoot() bool { return os.Geteuid() == 0 }
