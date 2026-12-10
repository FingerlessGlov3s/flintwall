package main

import (
	"os/exec"
	"strings"
)

// execProgram runs a program and waits for it.
func execProgram(path string) error { return exec.Command(path).Run() }

func splitLines(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") }

func splitColon(s string) []string { return strings.Split(s, ":") }
