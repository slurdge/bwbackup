# bwbackup

Back up a Bitwarden vault (bitwarden.com, bitwarden.eu, Vaultwarden or a
self-hosted Bitwarden server), and mirror it into a KeePass database.

| Command  | What it does                                                    | Status  |
|----------|-----------------------------------------------------------------|---------|
| `backup` | Save the vault, still encrypted, into a `.bwbak.zip` archive    | ready   |
| `verify` | Check that an archive decrypts with the master password         | ready   |
| `sync`   | Mirror the vault into a KeePass (`.kdbx`) file                  | planned |

## Encrypted backups

```console
$ export BWBACKUP_CLIENT_ID=user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
$ export BWBACKUP_CLIENT_SECRET=...
$ bwbackup backup --server eu --output-dir /backups
Backup written: /backups/me@example.com@bitwarden.eu-20261218-143005.bwbak.zip
  412 items, 23 folders, 4 collections, 1 organizations, 7/7 attachments
```

`backup` logs in with a **personal API key** when `--client-id` (or
`BWBACKUP_CLIENT_ID`) is given; the secret is read from
`BWBACKUP_CLIENT_SECRET`, or asked for. To get the key, in the web vault,
open Account settings → Security → Keys → View API key. Vaultwarden
shows it in the same place. This login skips two-factor authentication and
needs no master password, so backups can run unattended (cron, scheduled
task, container). Each key belongs to one account, so back up each account
with its own key.

With `--email` (or `BWBACKUP_EMAIL`), or without a client id, `backup` logs
in with your **email and master password**; an email takes precedence over a
client id:

```console
$ bwbackup backup --email me@example.com
Master password:
Two-step login code (authenticator app): 123456
```

When the server asks, it prompts for a two-step login code (authenticator
app, email or YubiKey) or for the code bitwarden.com emails to verify a new
device. This needs a terminal, and two-step login is never remembered. Duo
and passkeys need a browser, so accounts that only have those need an API key.

`--server` takes `us` (the default), `eu`, or the URL of a self-hosted server
such as `https://vault.example.com`.

### What is in an archive

A `.bwbak.zip` file is a zip archive holding:

- `sync.json`: the vault exactly as the server returned it, still encrypted;
- `identity.json`: the encrypted account keys and key-derivation settings,
  from the login response (access and refresh tokens are never saved);
- `attachments/`: the attachments, still encrypted;
- `manifest.json`: account, server, key-derivation settings, counts, and a
  SHA-256 of every file.

Nothing is decrypted while backing up.

### Security

- The archive is protected by your **master password** and nothing else. It
  is as sensitive as a copy of the server's database: anyone holding it can
  try to guess the master password offline. Store it accordingly.
- It decrypts with the master password the account had **when the backup was
  taken**. After changing your master password, older archives still need the
  old one.

### Settings

Every flag can also come from an environment variable:

| Flag           | Environment variable       |
|----------------|----------------------------|
| `--server`     | `BWBACKUP_SERVER`          |
| `--client-id`  | `BWBACKUP_CLIENT_ID`       |
| *(no flag)*    | `BWBACKUP_CLIENT_SECRET`   |
| `--email`      | `BWBACKUP_EMAIL`           |
| *(no flag)*    | `BWBACKUP_MASTER_PASSWORD` |
| `--output-dir` | `BWBACKUP_OUTPUT_DIR`      |

The client secret and master password have no flag, to keep them out of the
process list: they are read from the environment, or asked for. Other values
that are missing are asked for when running in a terminal.

bwbackup keeps a random device identifier in your configuration directory
(`%AppData%\bwbackup` on Windows, `~/.config/bwbackup` on Linux,
`~/Library/Application Support/bwbackup` on macOS); set
`BWBACKUP_CONFIG_DIR` to use another directory.

Exit codes: `0` success, `1` failure, `2` archive written but some
attachments are missing.

## Checking an archive

```console
$ bwbackup verify me@example.com@bitwarden.eu-20261218-143005.bwbak.zip
Master password of me@example.com:
Archive        me@example.com@bitwarden.eu-20261218-143005.bwbak.zip
Backup of      me@example.com on bitwarden.eu, 2026-12-18 14:30:05 UTC
Checksums      OK (10 files)
Items          412 decrypted: 405 active, 7 in trash, 0 archived
               login 380, secure note 20, card 6, identity 6
Folders        23
Organizations  1
Collections    4
Attachments    7 of 7 decrypted
Problems       none
```

`verify` works offline. It checks every file against its checksum, then
decrypts every item, folder, collection and attachment, including items in
the trash and item types it does not know yet. It shows counts and problems,
never names or content. The master password is asked for, or read from
`BWBACKUP_MASTER_PASSWORD`.

Exit codes: `0` everything decrypted, `1` unreadable archive or wrong
password, `2` some items or attachments could not be decrypted or are missing.
Accounts that use Bitwarden's newer encryption format are not supported yet.

## Building

Requires Go 1.26 or later.

```console
$ make build
$ ./bin/bwbackup --help
```

### Testing

```console
$ make test
```
