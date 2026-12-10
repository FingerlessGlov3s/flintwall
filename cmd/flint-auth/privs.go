package main

import (
	"regexp"
)

// flint-auth is one file, setuid root, in the image (A-462): the CLI's rescue set runs its
// rescue-shell, which needs root, and its rescue-log, which reads logd's root-only socket (A-522),
// and sshd runs its keys command as flintauth, which mustn't get root by it. So a setuid run of
// anything but those two drops to the real ids before it does anything, and those two, which keep
// root, take nothing from the environment that could steer them: not the cache's directory, nor the
// socket that says whether the core is answering.

// keepsRoot reports whether a run with these arguments keeps the root it was started with.
func keepsRoot(args []string) bool {
	return len(args) > 0 && (args[0] == "rescue-shell" || args[0] == "rescue-log")
}

var termRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)

// setuidEnv is the whole environment a setuid rescue-shell or rescue-log sees: a sane TERM and
// nothing else, so FLINTWALL_LOGIN_DIR and FLINT_SOCKET are their defaults. How the login was made
// is read from its session record, never from the environment (A-806).
func setuidEnv(getenv func(string) string) func(string) string {
	return func(name string) string {
		v := getenv(name)
		if name == "TERM" && termRe.MatchString(v) {
			return v
		}
		return ""
	}
}
