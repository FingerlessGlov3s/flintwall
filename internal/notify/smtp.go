package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/netguard"
)

// plainAuth is AUTH PLAIN, which net/smtp's own refuses to send over a connection without TLS. Here the
// caller has decided: security=none is allowed, and warned about (W-NOTIFY-1).
type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}
func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

func clean(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// SMTP is the real Sender. Addresses are the destination's; a message is plain text in UTF-8.
func SMTP(timeout time.Duration, now func() time.Time) Sender {
	if now == nil {
		now = time.Now
	}
	return func(ctx context.Context, d Destination, m Message) error {
		for _, a := range append([]string{d.From}, d.To...) {
			if _, err := mail.ParseAddress(a); err != nil || strings.ContainsAny(a, "\r\n") {
				return fmt.Errorf("%q is not an email address", a)
			}
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		dialer := &net.Dialer{Control: netguard.Control(d.AllowLocal)}
		if d.SrcAddress != "" {
			ip := net.ParseIP(d.SrcAddress)
			if ip == nil {
				return fmt.Errorf("source address %q is not an address", d.SrcAddress)
			}
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
		addr := net.JoinHostPort(d.Server, strconv.Itoa(d.Port))
		conn, err := dialer.DialContext(dctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("connecting to %s: %w", addr, err)
		}
		defer conn.Close()
		if dl, ok := dctx.Deadline(); ok {
			conn.SetDeadline(dl)
		}
		cfg := &tls.Config{ServerName: d.Server, InsecureSkipVerify: !d.CheckCert, MinVersion: tls.VersionTLS12} //nolint:gosec // the operator's choice, check-certificate=no
		if d.Security == "tls" {
			tc := tls.Client(conn, cfg)
			if err := tc.HandshakeContext(dctx); err != nil {
				return fmt.Errorf("TLS to %s: %w", addr, err)
			}
			conn = tc
		}
		c, err := smtp.NewClient(conn, d.Server)
		if err != nil {
			return fmt.Errorf("greeting from %s: %w", addr, err)
		}
		defer c.Close()
		if d.Security == "starttls" {
			if ok, _ := c.Extension("STARTTLS"); !ok {
				// Fail closed: a server that does not offer it is not sent the mail in the clear.
				return fmt.Errorf("%s does not offer STARTTLS, and security=starttls does not send in the clear", addr)
			}
			if err := c.StartTLS(cfg); err != nil {
				return fmt.Errorf("STARTTLS with %s: %w", addr, err)
			}
		}
		if d.User != "" {
			if err := c.Auth(plainAuth{d.User, d.Password}); err != nil {
				return fmt.Errorf("authenticating to %s: %w", addr, err)
			}
		}
		if err := c.Mail(d.From); err != nil {
			return fmt.Errorf("sender refused: %w", err)
		}
		for _, to := range d.To {
			if err := c.Rcpt(to); err != nil {
				return fmt.Errorf("recipient %s refused: %w", to, err)
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nAuto-Submitted: auto-generated\r\n\r\n%s",
			clean(d.From), clean(strings.Join(d.To, ", ")), clean(m.Subject), now().UTC().Format(time.RFC1123Z), strings.ReplaceAll(m.Body, "\n", "\r\n"))
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
}
