package cmd

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh/terminal"

	"github.com/slurdge/bwbackup/config"
	"github.com/slurdge/bwbackup/pkg/bwclient"
	"github.com/spf13/cobra"
	"github.com/tobischo/gokeepasslib/v3"
	"github.com/tobischo/gokeepasslib/v3/wrappers"
)

func mkValue(key string, value string) gokeepasslib.ValueData {
	return gokeepasslib.ValueData{Key: key, Value: gokeepasslib.V{Content: value}}
}

func mkProtectedValue(key string, value string) gokeepasslib.ValueData {
	return gokeepasslib.ValueData{
		Key:   key,
		Value: gokeepasslib.V{Content: value, Protected: wrappers.NewBoolWrapper(true)},
	}
}

func exportLoginEntry(client bwclient.Client, cipher bwclient.Cipher) (gokeepasslib.Entry, error) {
	entry := gokeepasslib.NewEntry()

	title, err := client.Decrypt(cipher.Name)
	if err != nil {
		return entry, err
	}
	entry.Values = append(entry.Values, mkValue("Title", string(title)))

	username, err := client.Decrypt(cipher.Login.Username)
	if err != nil {
		return entry, err
	}
	entry.Values = append(entry.Values, mkValue("UserName", string(username)))

	password, err := client.Decrypt(cipher.Login.Password)
	if err != nil {
		return entry, err
	}
	entry.Values = append(entry.Values, mkProtectedValue("Password", string(password)))

	notes, err := client.Decrypt(cipher.Login.Notes)
	if err != nil {
		return entry, err
	}
	entry.Values = append(entry.Values, mkValue("Notes", string(notes)))

	URI, err := client.Decrypt(cipher.Login.URI)
	if err != nil {
		return entry, err
	}
	entry.Values = append(entry.Values, mkValue("URL", string(URI)))

	return entry, nil
}

func syncDatabase(url string, username string, password string) error {

	client := bwclient.New(url)
	err := client.Login(username, password)
	err = client.Sync()

	filename := "bwexport.kdbx"

	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	// create root group
	rootGroup := gokeepasslib.NewGroup()
	rootGroup.Name = "Bitwarden"

	for _, cipher := range client.Vault.Ciphers {
		var entry gokeepasslib.Entry
		if cipher.Type == bwclient.EntryLogin {
			entry, err = exportLoginEntry(client, cipher)
			if err != nil {
				return err
			}
		} else {
			continue
		}
		rootGroup.Entries = append(rootGroup.Entries, entry)
	}
	db := &gokeepasslib.Database{
		Header:      gokeepasslib.NewHeader(),
		Credentials: gokeepasslib.NewPasswordCredentials(password),
		Content: &gokeepasslib.DBContent{
			Meta: gokeepasslib.NewMetaData(),
			Root: &gokeepasslib.RootData{
				Groups: []gokeepasslib.Group{rootGroup},
			},
		},
	}
	db.LockProtectedEntries()
	keepassEncoder := gokeepasslib.NewEncoder(file)
	if err := keepassEncoder.Encode(db); err != nil {
		log.Fatal(err)
	}

	log.Printf("Wrote kdbx file: %s", filename)
	return nil
}

// this is the sync command
var syncCmd = &cobra.Command{
	Use:   "sync [email] [url]",
	Short: "Sync the bitwarden database to a local keepass (kdbx) database",
	Run: func(cmd *cobra.Command, args []string) {
		log.Println(args)

		if len(args) > 0 {
			config.Config().Set("email", args[0])
		}
		if len(args) > 1 {
			config.Config().Set("url", args[1])
		}

		url := config.Config().GetString("url")
		email := config.Config().GetString("email")
		password := config.Config().GetString("password")
		reader := bufio.NewReader(os.Stdin)

		strings.TrimSpace(password)
		if email == "" {
			fmt.Print("Bitwarden username (email): ")
			email, _ = reader.ReadString('\n')
			email = strings.TrimSpace(email)
		}
		if password == "" {
			fmt.Print("Bitwarden password: ")
			bytePassword, _ := terminal.ReadPassword(int(syscall.Stdin))
			password = strings.TrimSpace(string(bytePassword))

		}
		syncDatabase(url, email, password)
	},
}

func init() {

	rootCmd.AddCommand(syncCmd)
}
