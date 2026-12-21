package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/term"
)

var stdinReader = bufio.NewReader(os.Stdin)

// masterPasswordHint explains, when there is no terminal, why the master
// password cannot be given another way.
const masterPasswordHint = "it can only be typed in a terminal"

func interactive() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// promptLine asks for a visible value. hint names the flag or environment
// variable to use when there is no terminal to ask on.
func promptLine(label, hint string) (string, error) {
	if !interactive() {
		return "", fmt.Errorf("%s is required (%s)", label, hint)
	}
	fmt.Fprintf(os.Stderr, "%s: ", label)
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	if line = strings.TrimSpace(line); line == "" {
		return "", errors.New(label + " is required")
	}
	return line, nil
}

// promptSecret asks for a hidden value. It is returned as typed, spaces
// included: a master password may start or end with one.
func promptSecret(label, hint string) (string, error) {
	s, err := readSecret(label, hint)
	if err == nil && strings.TrimSpace(s) == "" {
		return "", errors.New(label + " is required")
	}
	return s, err
}

// readSecret asks for a hidden value, which may be empty.
func readSecret(label, hint string) (string, error) {
	if !interactive() {
		return "", fmt.Errorf("%s is required (%s)", label, hint)
	}
	fmt.Fprintf(os.Stderr, "%s: ", label)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// printable returns s with the characters that are not graphic (control
// characters, terminal escape sequences, bidirectional overrides) escaped as
// in Go source, so that text from an archive, a server or a shared vault
// cannot drive the terminal or disguise a prompt. Other text is unchanged.
func printable(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsGraphic(r) }) {
		return s
	}
	q := strconv.QuoteToGraphic(s)
	return q[1 : len(q)-1]
}
