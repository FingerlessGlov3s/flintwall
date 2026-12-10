package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Mail goes out through a helper that runs as an unprivileged user, as webhooks do: the SMTP dialogue
// and the TLS handshake with a remote server are not the core's root process's business, and the
// traffic leaves as a user a firewall rule can match.

// MailJob is what the helper is given on its standard input: the destination, its password resolved
// (the pipe is the only place it goes), and the message.
type MailJob struct {
	Dest Destination `json:"dest"`
	Msg  Message     `json:"msg"`
}

// MailAnswer is what the helper says on its standard output. Error is empty for a sent message.
type MailAnswer struct {
	Error string `json:"error,omitempty"`
}

// Runner runs the helper with in on its standard input and gives what it wrote, giving up after limit.
type Runner func(ctx context.Context, in []byte, limit time.Duration) ([]byte, error)

// ViaHelper is a Sender that hands each message to the helper. timeout bounds one send; the helper
// bounds the dialogue itself and the limit given to the runner is that and a margin.
func ViaHelper(run Runner, timeout time.Duration) Sender {
	return func(ctx context.Context, d Destination, m Message) error {
		in, err := json.Marshal(MailJob{Dest: d, Msg: m})
		if err != nil {
			return err
		}
		out, err := run(ctx, in, timeout+5*time.Second)
		if err != nil {
			return fmt.Errorf("mail helper: %w", err)
		}
		var a MailAnswer
		if err := json.Unmarshal(out, &a); err != nil {
			return fmt.Errorf("the mail helper's answer: %w", err)
		}
		if a.Error != "" {
			return errors.New(a.Error)
		}
		return nil
	}
}

// Handle is the helper's work: read a job, send it in this process, and answer. A job it can't read is
// an error answer, never a send.
func Handle(ctx context.Context, in []byte, send Sender) []byte {
	var j MailJob
	a := MailAnswer{Error: "the mail helper couldn't read its job"}
	if err := json.Unmarshal(in, &j); err == nil {
		a.Error = ""
		if err := send(ctx, j.Dest, j.Msg); err != nil {
			a.Error = err.Error()
		}
	}
	out, _ := json.Marshal(a)
	return out
}
