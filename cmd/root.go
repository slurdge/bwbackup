package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"

	"github.com/slurdge/bwbackup/config"
	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Exit codes.
const (
	exitOK      = 0
	exitFatal   = 1
	exitPartial = 2 // finished, but some items could not be saved
)

// exitError ends the program with a specific exit code.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

var verbose bool

var rootCmd = &cobra.Command{
	Use:   "bwbackup",
	Short: "Back up a Bitwarden vault and mirror it into KeePass",
	Long: `bwbackup backs up a Bitwarden or Vaultwarden vault.

  backup   save the vault, still encrypted, into a ` + bwarchive.Extension + ` archive
  verify   decrypt an archive and report what it holds
  sync     mirror the vault, from the server or an archive, into a KeePass file`,
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		level := slog.LevelInfo
		if verbose {
			level = slog.LevelDebug
		}
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
		// Bind only the running command's flags: viper keeps one binding per
		// key, so binding every command's --server at init would let the last
		// one registered win.
		var err error
		cmd.Flags().VisitAll(func(f *pflag.Flag) {
			if bindErr := config.Get().BindPFlag(f.Name, f); bindErr != nil && err == nil {
				err = bindErr
			}
		})
		return err
	},
}

func init() {
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "show debug messages")
}

// Execute runs the command line and exits with the right code.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := rootCmd.ExecuteContext(ctx)
	stop()
	if err == nil {
		os.Exit(exitOK)
	}
	fmt.Fprintln(os.Stderr, "Error:", err)
	var e *exitError
	if errors.As(err, &e) {
		os.Exit(e.code)
	}
	os.Exit(exitFatal)
}
