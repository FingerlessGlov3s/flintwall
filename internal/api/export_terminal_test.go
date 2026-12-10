package api

import "time"

// SetTerminalPingForTest shortens the terminal's ping, as eventPing is shortened for the event socket.
func SetTerminalPingForTest(d time.Duration) { terminalPing = d }
