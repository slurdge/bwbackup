package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"

	"github.com/slurdge/bwbackup/config"
	"github.com/slurdge/bwbackup/pkg/bwclient"
)

// login logs in with the email and master password when an email is given,
// else with the personal API key when one is, else asks for the email. It
// returns the master password when one was typed, "" otherwise.
func login(ctx context.Context, client *bwclient.Client) (*bwclient.Session, string, error) {
	cfg := config.Get()
	var err error
	email := cfg.GetString("email")
	if clientID := cfg.GetString("client-id"); email == "" && clientID != "" {
		secret := cfg.GetString("client-secret")
		if secret == "" {
			if secret, err = promptSecret("API key client_secret", "BWBACKUP_CLIENT_SECRET"); err != nil {
				return nil, "", err
			}
		}
		slog.Info("logging in with the API key", "server", client.Server().Name)
		s, err := client.LoginAPIKey(ctx, clientID, secret)
		return s, "", err
	}

	if email == "" {
		if email, err = promptLine("Email", "--email or BWBACKUP_EMAIL, or an API key: --client-id or BWBACKUP_CLIENT_ID"); err != nil {
			return nil, "", err
		}
	}
	password, err := promptSecret("Master password", masterPasswordHint)
	if err != nil {
		return nil, "", err
	}
	slog.Info("logging in with the master password", "server", client.Server().Name)
	s, err := client.LoginPassword(ctx, email, password, terminalPrompts)
	return s, password, err
}

const codeHint = "run in a terminal, or use a personal API key"

// terminalPrompts asks for two-step login and new-device codes.
var terminalPrompts = bwclient.LoginPrompts{
	Choose: func(methods []bwclient.TwoFactorMethod) (bwclient.TwoFactorMethod, error) {
		if !interactive() {
			return 0, errors.New("a two-step login method must be chosen (" + codeHint + ")")
		}
		for i, m := range methods {
			fmt.Fprintf(os.Stderr, "  %d) %s\n", i+1, m)
		}
		answer, err := promptLine("Two-step login method", codeHint)
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(answer)
		if err != nil || n < 1 || n > len(methods) {
			return 0, fmt.Errorf("no method %q", answer)
		}
		return methods[n-1], nil
	},
	Code: func(label string) (string, error) { return promptLine(label, codeHint) },
}
