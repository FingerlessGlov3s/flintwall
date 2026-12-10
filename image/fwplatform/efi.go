package main

import (
	"bytes"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// SetEFICmdline writes a new text into the .cmdline section of a unified kernel image, padding
// with spaces. The build pads the section, so this needs no objcopy on the box.
func SetEFICmdline(inPath, outPath, text string) error {
	image, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	if err := patchEFICmdline(image, text); err != nil {
		return err
	}
	return writeFileAtomic(outPath, image, 0o755)
}

// writeFileAtomic writes a file beside its name, syncs it, and renames it over the name, so a power cut
// leaves the old file or the new one and never a cut-off one. On a FAT partition the rename
// is not atomic either, but its window is a directory update and not the 69 MB of data. A name left
// behind by a cut is an extra file, which sync-esp removes.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func patchEFICmdline(image []byte, text string) error {
	file, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return err
	}
	section := file.Section(".cmdline")
	if section == nil {
		return errors.New("no .cmdline section")
	}
	size := int(section.Size)
	if int(section.VirtualSize) < size {
		size = int(section.VirtualSize)
	}
	if len(text) > size {
		return fmt.Errorf("command line is %d bytes, the section holds %d", len(text), size)
	}
	start := int(section.Offset)
	if start+size > len(image) {
		return errors.New(".cmdline section runs past the end of the file")
	}
	copy(image[start:start+size], text+strings.Repeat(" ", size-len(text)))
	return nil
}

// EFICmdline reads a unified kernel image's command line back. It reads the headers and the
// section only, not the whole image: the boot menu is about 69 MB, and the core's periodic pass
// reads every menu on every boot partition, freshly mounted, so a whole read was over 100 MB from
// the disk each time (A-4600).
func EFICmdline(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	file, err := pe.NewFile(f)
	if err != nil {
		return "", err
	}
	section := file.Section(".cmdline")
	if section == nil {
		return "", errors.New("no .cmdline section")
	}
	data, err := section.Data()
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), " \x00"), nil
}

// BootEntry is one line of efibootmgr's verbose output.
type BootEntry struct {
	Num   string
	Label string
	Path  string
}

var bootLineRe = regexp.MustCompile(`^Boot([0-9A-Fa-f]{4})(\*?) (.*)$`)

// ParseBootEntries reads `efibootmgr -v`. It returns entries and the current BootOrder.
func ParseBootEntries(out string) (entries []BootEntry, order []string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if rest, ok := strings.CutPrefix(line, "BootOrder: "); ok {
			for _, n := range strings.Split(rest, ",") {
				if n = strings.TrimSpace(n); n != "" {
					order = append(order, strings.ToUpper(n))
				}
			}
			continue
		}
		m := bootLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		label, path, _ := strings.Cut(m[3], "\t")
		entries = append(entries, BootEntry{Num: strings.ToUpper(m[1]), Label: strings.TrimSpace(label), Path: strings.TrimSpace(path)})
	}
	return entries, order
}

// IsNetworkBoot says whether an entry starts the machine from the network. A network-boot
// entry first in BootOrder cost the boot spike 4 minutes of timeouts per boot, and a firewall
// on an untrusted port has no business booting whatever answers.
func IsNetworkBoot(e BootEntry) bool {
	p := strings.ToLower(e.Path)
	l := strings.ToLower(e.Label)
	return strings.Contains(p, "mac(") || strings.Contains(p, "ipv4(") || strings.Contains(p, "ipv6(") ||
		strings.Contains(p, "uri(") || strings.Contains(l, "pxe") || strings.Contains(l, "network") ||
		strings.Contains(l, "http boot")
}

// PlanBootOrder puts ours first, in the order given, then every other entry that isn't network
// boot, keeping the firmware's order. A network-boot entry leaves BootOrder but stays in NVRAM,
// so an operator can still pick it from the firmware's own menu.
func PlanBootOrder(ours []string, entries []BootEntry, order []string) []string {
	byNum := map[string]BootEntry{}
	for _, e := range entries {
		byNum[e.Num] = e
	}
	plan := append([]string{}, ours...)
	skip := map[string]bool{}
	for _, n := range ours {
		skip[n] = true
	}
	for _, n := range order {
		e, known := byNum[n]
		if skip[n] || !known || IsNetworkBoot(e) {
			continue
		}
		skip[n] = true
		plan = append(plan, n)
	}
	return plan
}
