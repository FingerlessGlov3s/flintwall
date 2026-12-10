//go:build linux

package main

import "log/syslog"

// systemLog writes one line to the system log at once, as an alert from the auth facility.
func systemLog(msg string) error {
	w, err := syslog.New(syslog.LOG_ALERT|syslog.LOG_AUTH, "flint-auth")
	if err != nil {
		return err
	}
	defer w.Close()
	return w.Alert(msg)
}
