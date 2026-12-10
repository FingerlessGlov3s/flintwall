package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/termsafe"
)

// logdSocket is where flintwall-logd answers. It's root's alone, so the rescue log reads it from
// this setuid program, once the login cache says the account may (A-522).
const logdSocket = "/run/flintwall/logd.sock"

var errNoLog = errors.New("this account's group may not read /log, so the rescue set can't show it either")

// rescueLogAllowed is who may read the log with the core down: no more than the core would let
// them (A-522). The account running this, by its real uid, must be in the login cache, enabled,
// with a group whose path rules read /log, and, as for the rescue shell, not a password login of
// an account that needs a second factor nobody can check now (A-502). Root, and a uid the cache
// doesn't know, are refused.
func rescueLogAllowed(c *login.Cache, uid uint32, lookup lookupLogin) error {
	var who *login.User
	for i := range c.Users.Users {
		if c.Users.Users[i].UID == uid && uid != 0 {
			who = &c.Users.Users[i]
		}
	}
	if who == nil || who.Disabled {
		return errors.New("this account isn't in the login cache, or is disabled")
	}
	if !who.ReadLog {
		return errNoLog
	}
	return rescueLoginOK(who.SecondFactor, who.Name, lookup)
}

// rescueLogRead is the rescue set's log: the newest lines, read from logd itself, as the core that
// serves /log isn't answering. limit= is how many, 50 by default, text= a case-insensitive
// substring and topic= a list of topics.
func rescueLogRead(socket string, args []string, out io.Writer) error {
	f := logd.Filter{Limit: 50}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		switch {
		case ok && k == "limit":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 1000 {
				return errors.New("limit is a number from 1 to 1000")
			}
			f.Limit = n
		case ok && k == "text" && v != "":
			f.Text = v
		case ok && k == "topic" && v != "":
			f.Topics = strings.Split(v, ",")
		default:
			return fmt.Errorf("log takes limit=, text= and topic=, not %q", a)
		}
	}
	c := logd.NewClient(socket)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	es, err := c.Read(ctx, f)
	if err != nil {
		return fmt.Errorf("logging isn't answering either: %w", err)
	}
	// What a log line holds is written to a terminal: a control character in it, from a sender's
	// program or event or a field the core was given, is shown as an escape.
	out = termsafe.Writer{W: out}
	for i := range es {
		fmt.Fprintln(out, logLine(&es[i]))
	}
	if len(es) == 0 {
		fmt.Fprintln(out, "no log lines match")
	}
	return nil
}

// logLine is one entry as the rescue set prints it: when, how bad, the topic, who said it, and what.
func logLine(e *logd.Entry) string {
	who := e.Program
	if who == "" {
		who = e.Source
	}
	return fmt.Sprintf("%s %s %s %s: %s", e.Time.Local().Format("2006-01-02 15:04:05"), e.Severity, e.Topic, who, e.Text())
}
