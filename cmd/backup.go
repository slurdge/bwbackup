package cmd

import (
	"fmt"
	"log/slog"

	"github.com/slurdge/bwbackup/config"
	"github.com/slurdge/bwbackup/pkg/bwarchive"
	"github.com/slurdge/bwbackup/pkg/bwclient"
	"github.com/slurdge/bwbackup/version"
	"github.com/spf13/cobra"
)

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Save the vault, still encrypted, into a " + bwarchive.Extension + " archive",
	Long: `Save the vault exactly as the server stores it, still encrypted, together with
the encrypted account keys and key-derivation settings. The archive can be
decrypted later, offline, with the master password the account had at the time
of the backup. Anyone holding the archive can try to guess that password
offline, so store it as carefully as the password itself.

Logging in uses a personal API key when --client-id is set (web vault:
Account settings > Security > Keys > View API key). It skips two-step login
and needs no master password, so backups can run unattended. Each key belongs
to one account; run once per account.

Logging in uses the email and master password when --email is set (the
client id is then ignored) or when no client id is. When the server asks, a
two-step login code (authenticator app, email or YubiKey) or the code it
emails to verify a new device is asked for, so this needs a terminal. Duo and
passkeys need a browser: use an API key instead.

Settings can come from flags or environment variables:
  --server      BWBACKUP_SERVER           us (default), eu, or your server's URL
  --client-id   BWBACKUP_CLIENT_ID        starts with "user."
                BWBACKUP_CLIENT_SECRET    asked for if not set
  --email       BWBACKUP_EMAIL            takes precedence over the client id
                BWBACKUP_MASTER_PASSWORD  asked for if not set
  --output-dir  BWBACKUP_OUTPUT_DIR
The secret and the master password have no flag, to keep them out of the
process list. Other missing values are asked for when running in a terminal.

Archives are named <email>@<server>-<YYYYMMDD-HHMMSS>` + bwarchive.Extension + ` (UTC).
Exit code 2 means the archive was written but some attachments are missing.`,
	Args: cobra.NoArgs,
	RunE: runBackup,
}

func init() {
	f := backupCmd.Flags()
	f.String("server", "us", "us, eu, or the URL of a self-hosted server")
	f.String("client-id", "", "personal API key client_id (user.…); the secret is asked for, or read from BWBACKUP_CLIENT_SECRET")
	f.String("email", "", "log in with this email and the master password, ignoring --client-id; the password is asked for, or read from BWBACKUP_MASTER_PASSWORD")
	f.String("output-dir", ".", "directory to write the archive to")
	f.Bool("no-attachments", false, "do not download attachments")
	rootCmd.AddCommand(backupCmd)
}

func runBackup(cmd *cobra.Command, _ []string) error {
	cfg := config.Get()
	server, err := bwclient.ParseServer(cfg.GetString("server"))
	if err != nil {
		return err
	}
	client := bwclient.New(server, loadDevice(), bwclient.WithUserAgent("bwbackup/"+version.Version))
	ctx := cmd.Context()
	session, err := login(ctx, client)
	if err != nil {
		return err
	}
	res, err := client.Backup(ctx, session, bwclient.BackupOptions{
		OutputDir:       cfg.GetString("output-dir"),
		SkipAttachments: cfg.GetBool("no-attachments"),
		Tool:            "bwbackup " + version.Version,
	})
	if err != nil {
		return err
	}

	c := res.Manifest.Counts
	fmt.Printf("Backup written: %s\n", res.Path)
	fmt.Printf("  %d items, %d folders, %d collections, %d organizations, %d/%d attachments\n",
		c.Ciphers, c.Folders, c.Collections, c.Organizations, c.AttachmentsSaved, c.Attachments)
	if res.FailedAttachments > 0 {
		return &exitError{code: exitPartial, err: fmt.Errorf("%d attachment(s) could not be downloaded; see the warnings above", res.FailedAttachments)}
	}
	return nil
}

// loadDevice returns this installation's stable device identity. Without a
// usable configuration directory, a one-off identity is used: the server may
// then treat every run as a new device.
func loadDevice() bwclient.Device {
	dir, err := config.Dir()
	if err == nil {
		var d bwclient.Device
		if d, err = bwclient.LoadOrCreateDevice(dir); err == nil {
			return d
		}
	}
	slog.Warn("cannot store the device identifier; using a temporary one", "error", err)
	return bwclient.NewDevice()
}
