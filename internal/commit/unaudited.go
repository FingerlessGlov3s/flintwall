package commit

import (
	"errors"
	"fmt"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// unauditedFile is where the records of root shells that ran with the audit log unwritable wait, in
// the state directory, so a reboot before the log works again doesn't lose them (A-1003).
const unauditedFile = "shell-unaudited.json"

// unauditedAlarm is raised while any such record waits.
const unauditedAlarm = "shell-unaudited"

// auditShell puts a root shell's start, or a shell command's text, on the audit record before it
// runs, and the shell runs only if that is done (A-1000). The one exception is a log that can't be
// written (a full or failing disk, a closed or unrepaired file): then the shell is allowed, so the
// operator can get in to fix the log without the console, and it is made loud instead (A-1003). The
// alarm names who, when, from where and why; the system log says it at once; and the record is held
// in memory and in unauditedFile until the audit log takes it. Any other failure, such as an entry
// that can't be encoded, is a fault of the core's own and still refuses the shell.
func (e *Engine) auditShell(a Actor, entry store.AuditEntry) error {
	e.flushDeferred()
	err := e.audit.Append(entry)
	if err == nil {
		return nil
	}
	if !errors.Is(err, store.ErrAuditUnwritable) {
		return err
	}
	e.deferShell(a, entry, err)
	return nil
}

func (e *Engine) deferShell(a Actor, entry store.AuditEntry, cause error) {
	at := e.now().UTC()
	source := a.Source
	if source == "" {
		source = "the local socket"
	}
	who := fmt.Sprintf("%s (via %s, from %s, session %s)", a.User, a.Via, source, a.Session)
	what := fmt.Sprintf("root shell opened by %s at %s ran with no audit record: the audit log can't be written: %v. %s: %s",
		who, at.Format(time.RFC3339), cause, entry.Event, entry.Detail)
	rec := store.AuditEntry{Event: "shell.unaudited", User: a.User, Group: a.Group, Via: a.Via, Token: a.Token,
		Source: a.Source, Session: a.Session, Result: "failed",
		Detail: what + " (recorded late, when the audit log could be written again)"}
	e.log.Error("shell-unaudited: a root shell ran with the audit log unwritable", "user", a.User, "via", a.Via,
		"source", a.Source, "session", a.Session, "event", entry.Event, "detail", entry.Detail, "error", cause)
	e.deferredMu.Lock()
	e.deferred = append(e.deferred, rec)
	e.deferredN.Store(int32(len(e.deferred)))
	// The disk that can't take the audit log may not take this file either: the record is then in
	// memory, the system log and the alarm, and the failure is said.
	if err := e.stateDir.Save(unauditedFile, e.deferred); err != nil {
		e.log.Error("shell-unaudited: the held record can't be saved, so a reboot would lose it", "error", err)
		what += " (the held record could not be saved to disk: " + err.Error() + ")"
	}
	e.deferredMu.Unlock()
	e.raiseAlarm(unauditedAlarm, what)
}

// flushDeferred writes the held records of unaudited shells to the audit log, and when all are in,
// removes the file and clears the alarm. A log that still can't be written keeps them all.
func (e *Engine) flushDeferred() {
	if e.deferredN.Load() == 0 {
		return
	}
	e.deferredMu.Lock()
	defer e.deferredMu.Unlock()
	wrote := 0
	for _, rec := range e.deferred {
		if err := e.audit.Append(rec); err != nil {
			break
		}
		wrote++
	}
	if wrote == 0 && len(e.deferred) > 0 {
		return
	}
	e.deferred = e.deferred[wrote:]
	e.deferredN.Store(int32(len(e.deferred)))
	if len(e.deferred) > 0 {
		if err := e.stateDir.Save(unauditedFile, e.deferred); err != nil {
			e.log.Error("shell-unaudited: the held records can't be saved", "error", err)
		}
		return
	}
	if err := e.stateDir.Remove(unauditedFile); err != nil {
		e.log.Error("shell-unaudited: the written records' file can't be removed, so they may be repeated after a restart", "error", err)
	}
	e.clearAlarm(unauditedAlarm)
}

// loadDeferred reads back what a reboot would otherwise lose, and writes it if the log can now take
// it. A file that can't be read is an alarm, not a silent loss.
func (e *Engine) loadDeferred() {
	if _, err := e.stateDir.Load(unauditedFile, &e.deferred); err != nil {
		e.log.Error("shell-unaudited: the held records can't be read", "error", err)
		e.raiseAlarm(unauditedAlarm, "records of root shells that ran with no audit record are held in "+unauditedFile+" and it can't be read: "+err.Error())
		return
	}
	e.deferredN.Store(int32(len(e.deferred)))
	e.flushDeferred()
}
