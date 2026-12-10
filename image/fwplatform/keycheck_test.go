package main

import (
	"strings"
	"testing"
)

// The installer takes only what the core's first config will take. An SSH key that lost a character,
// or its end, is refused here, at the answer file and at the first config, not at the first boot, where the
// core would refuse the whole file on every boot. The control: the whole key is accepted.
func TestInstallerRefusesAKeyTheCoreWouldRefuse(t *testing.T) {
	whole := strings.Fields(goodKey)[1] // the base64 of a good ed25519 key
	cut := func(s string, i int) string { return s[:i] + s[i+1:] }
	bad := map[string]string{
		"nine characters cut from the end": "ssh-ed25519 " + whole[:len(whole)-9],
		"one removed from the middle":      "ssh-ed25519 " + cut(whole, 20),
		"a stub":                           "ssh-ed25519 AAAA",
		"another type's name":              "ssh-rsa " + whole,
	}
	for name, k := range bad {
		t.Run(name, func(t *testing.T) {
			text := "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + k + "\nadmin-password-hash=" + goodHash + "\n"
			if _, err := ParseAnswer(strings.NewReader(text)); err == nil {
				t.Error("the answer file took a key the core refuses")
			}
			if _, err := FirstUserFrom("none", "none", k, goodHash); err == nil {
				t.Error("the first config took a key the core refuses")
			}
		})
	}
	text := "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\n"
	if _, err := ParseAnswer(strings.NewReader(text)); err != nil {
		t.Errorf("control: the whole key was refused: %v", err)
	}
	if _, err := FirstUserFrom("none", "none", goodKey, goodHash); err != nil {
		t.Errorf("control: the whole key was refused by the first config: %v", err)
	}
}

// The boot menu's wait is what the core takes: -1 (a key, for ever, A-3052) and 0 to 600. A wait outside it made a
// first config the core refused. It is refused at the answer file now. The controls: -1, 0, 5 and 600 are accepted.
func TestInstallerBootMenuWaitIsTheCoresRange(t *testing.T) {
	try := func(v string) error {
		text := "answer-version=1\naction=dry-run\ndisks=/dev/sda\nadmin-ssh-key=" + goodKey + "\nadmin-password-hash=" + goodHash + "\nboot-menu-timeout=" + v + "\n"
		_, err := ParseAnswer(strings.NewReader(text))
		return err
	}
	for _, v := range []string{"601", "900", "3600", "-2", "-600"} {
		if err := try(v); err == nil {
			t.Errorf("boot-menu-timeout=%s was accepted: the core refuses it", v)
		}
	}
	for _, v := range []string{"-1", "0", "5", "30", "600"} {
		if err := try(v); err != nil {
			t.Errorf("control: boot-menu-timeout=%s was refused: %v", v, err)
		}
	}
}
