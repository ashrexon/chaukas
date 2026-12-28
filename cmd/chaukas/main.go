package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/ashrexon/chaukas/internal/app"
	"golang.org/x/term"
)

func main() {
	if err := app.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, terminalPassword); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func terminalPassword(confirm bool) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("a terminal is required for the hidden passphrase prompt")
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Create a passphrase (12–127 bytes): ")
	} else {
		fmt.Fprint(os.Stderr, "Passphrase: ")
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Type it again: ")
		again, readErr := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if readErr != nil {
			return "", readErr
		}
		if string(value) != string(again) {
			return "", errors.New("passphrases did not match")
		}
	}
	return string(value), nil
}
