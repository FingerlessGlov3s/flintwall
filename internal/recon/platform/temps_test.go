package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An input with nothing wired to it reads about -70 C: the box does not list it as a temperature, and a real one
// beside it stays.
func TestTemperaturesLeaveOutAnInputWithNoProbe(t *testing.T) {
	sys := t.TempDir()
	d := filepath.Join(sys, "class", "hwmon", "hwmon0")
	os.MkdirAll(d, 0o755)
	for f, v := range map[string]string{"name": "it8786", "temp1_input": "36000", "temp2_input": "-70000", "temp3_input": "130000", "temp3_crit": "100000"} {
		os.WriteFile(filepath.Join(d, f), []byte(v+"\n"), 0o644)
	}
	got := strings.Join(New(Options{Sys: sys}).temperatures(), "|")
	if !strings.Contains(got, "temp1: 36.0 C") {
		t.Errorf("a real temperature is listed: %s", got)
	}
	if strings.Contains(got, "temp2") {
		t.Errorf("-70 C is no temperature: %s", got)
	}
	if !strings.Contains(got, "temp3: 130.0 C") {
		t.Errorf("a hot input with a limit is still shown (the control): %s", got)
	}
}
