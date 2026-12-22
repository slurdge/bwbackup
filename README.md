# bwbackup

Back up a Bitwarden vault (bitwarden.com, bitwarden.eu, Vaultwarden or a
self-hosted Bitwarden server), and mirror it into a KeePass database.

| Command  | What it does                                                    | Status  |
|----------|-----------------------------------------------------------------|---------|
| `backup` | Save the vault, still encrypted, into a `.bwbak.zip` archive    | ready   |
| `verify` | Check that an archive decrypts with the master password         | ready   |
| `sync`   | Mirror the vault into a KeePass (`.kdbx`) file                  | ready   |

bwbackup is NOT affiliated with bitwarden. The author believes that using "bw" as a shorthand
is ok.

## Security

This is the most important part: bwbackup should never lessen security. Great review and care
has been put in order not leak secrets.
Threat model is twofold:
- **You trust the Bitwarden server**. In this case, bwbackup does not have to protect
against a tampered archive, the server providing the archive is under the same level
as trust as the archiving process. Still, everything is encrypted, and redundant info
shouldn't be exploitable.
- **You do not trust the server and/or you are using shared collections where you do not 
trust the collections users**. In that case, the threat would be to have a crafted archive,
that, once decrypted and loaded into a keepass program, exflitrate information. Under this
assumption, bwbackup tries its best to remove automation, placeholders etc. Still, it would
require an user to blindly trust the URL field of the keepass export to have any effect.

As this program targets mostly self hosters or users of the official Bitwarden servers.

Other considerations:
- The archive is protected by your **master password** and nothing else. It
  is as sensitive as a copy of the server's database: anyone holding it can
  try to guess the master password offline. Store it accordingly.
- It decrypts with the master password the account had **when the backup was
  taken**. After changing your master password, older archives still need the
  old one.
- The icons are not downloaded unless very explicitly requested. That way, no
external fetch to get the icons are made. The server URL must be set explicitly (see below).

## Installing

**Recommended at first.** Do not trust blindly a repository and download a binary.
First, read the code yourself (it's quite small) and check that there is effectively no
outside calls. Then compile it yourself (second method below) and use it.

I would recommend using the binaries either with test data or after the program established
trust. This section will be reworded after that.

**Binaries.** The [releases page](https://github.com/slurdge/bwbackup/releases)
has archives for Linux, macOS, Windows, FreeBSD, OpenBSD and NetBSD, and `.deb`,
`.rpm` and `.apk` packages for Linux (`apt install ./FILE.deb`,
`dnf install ./FILE.rpm`, `apk add --allow-untrusted FILE.apk`: the packages
themselves are not signed, see below to check them). macOS blocks the downloaded program, which
is not signed with an Apple certificate, until you allow it with
`xattr -d com.apple.quarantine bwbackup`.

**Go.** `go install github.com/slurdge/bwbackup@latest`

**Docker.** The image is `ghcr.io/slurdge/bwbackup`, for amd64, arm64 and
arm/v7. It writes to `/backups`, and keeps its device identifier in `/config`:
keep both in volumes, or Bitwarden sees a new device on every run.

```console
$ docker run --rm -v bwbackup-config:/config -v bwbackup-data:/backups \
    -e BWBACKUP_SERVER=eu -e BWBACKUP_CLIENT_ID -e BWBACKUP_CLIENT_SECRET \
    ghcr.io/slurdge/bwbackup backup
```

`verify` and `sync` ask for the master password, so they need a terminal:
`docker run --rm -it ...`. The program runs as user 65532. To write to a
directory of yours instead of a volume, run it as yourself, with
`--user "$(id -u):$(id -g)"`, and give it directories you own for both paths.

**Checking a download.** Every archive, package and image is attested: GitHub
certifies that it was built from this repository. With the
[GitHub CLI](https://cli.github.com):

```console
$ gh attestation verify bwbackup_0.1.0_linux_amd64.tar.gz --repo slurdge/bwbackup
$ gh attestation verify oci://ghcr.io/slurdge/bwbackup:0.1.0 --repo slurdge/bwbackup
```

## Encrypted backups

```console
$ export BWBACKUP_CLIENT_ID=user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
$ export BWBACKUP_CLIENT_SECRET=...
$ bwbackup backup --server eu --output-dir /backups
Backup written: /backups/me@example.com@bitwarden.eu-20260101-120000.bwbak.zip
  412 items, 23 folders, 4 shared folders, 1 shared vaults, 7/7 attachments
```

`backup` logs in with a **personal API key** when `--client-id` (or
`BWBACKUP_CLIENT_ID`) is given; the secret is read from
`BWBACKUP_CLIENT_SECRET`, or asked for. To get the key, in the web vault,
open Account settings → Security → Keys → View API key. This login skips two-factor authentication and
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
app, email or security key) or for the code bitwarden.com emails to verify a new
device. This needs a terminal, and two-step login is never remembered. Duo
and passkeys need a browser, so accounts that only have those need an API key.

`--server` takes `us` (the default), `eu`, or the URL of a self-hosted server
such as `https://vault.example.com`. Plain `http` is only accepted for a server
on this machine (`localhost`, `127.0.0.1`, `::1`).

### What is in an archive

A `.bwbak.zip` file is a zip archive holding:

- `sync.json`: the vault exactly as the server returned it, still encrypted;
- `attachments/`: the attachments, still encrypted;
- `manifest.json`: account, server, key-derivation settings, counts, and a
  SHA-256 of every file.

Nothing is decrypted while backing up.

### Settings

Every flag can also come from an environment variable:

| Flag           | Environment variable       |
|----------------|----------------------------|
| `--server`     | `BWBACKUP_SERVER`          |
| `--client-id`  | `BWBACKUP_CLIENT_ID`       |
| *(no flag)*    | `BWBACKUP_CLIENT_SECRET`   |
| `--email`      | `BWBACKUP_EMAIL`           |
| `--output-dir` | `BWBACKUP_OUTPUT_DIR`      |

The client secret has no flag, to keep it out of the process list: it is read
from the environment, or asked for. The **master password is only ever typed
in the terminal**: no flag, environment variable or file can hold it. Other
values that are missing are asked for when running in a terminal.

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
Shared vaults  1
Shared folders 4
Attachments    7 of 7 decrypted
Problems       none
```

`verify` works offline. It checks every file against its checksum, then
decrypts every item, folder, shared folder and attachment, including items in
the trash and item types it does not know yet. It shows counts and problems,
never names or content. The master password is asked for in the terminal.

Exit codes: `0` everything decrypted, `1` unreadable archive or wrong
password, `2` some items or attachments could not be decrypted or are missing.
Accounts that use Bitwarden's newer encryption format are not supported yet.

## Mirroring into KeePass

```console
$ bwbackup sync --email me@example.com --server eu
Master password:
KeePass password (Enter to use the master password):
KeePass file written: me@example.com@eu.kdbx
  412 created, 0 updated, 0 moved, 0 recycled, 0 unchanged
  296 website icon(s) fetched, 12 website(s) without one
```

`sync` decrypts the vault and mirrors it into a KeePass file, created if
needed. The vault comes from the server (logging in as `backup` does; nothing
else is written) or, with `--from`, from a backup archive, offline unless
you ask for website icons (see below). Run it again at any time: only what changed in
Bitwarden changes in the file.

The file is `--to`. By default it is `<email>@<server>.kdbx` in the current
directory (the name `backup` gives its archives, without the time), or, with
`--from`, the archive's name with `.kdbx` instead of `.bwbak.zip`, next to it.

The mirror goes at the top level of the file (a new file's top group is named
`Bitwarden`). `--group NAME` puts it in a
group of that name instead, to keep it apart from other entries in the file,
or from another account's mirror. Changing `--group` later moves the mirror;
a group it leaves empty goes to the recycle bin. The mirror holds:

- one group per folder, nested as Bitwarden shows them; items without a
  folder go directly at the top (or in the `--group` group);
- `Shared vaults`, with one group per organization holding its shared
  folders. An item in several shared folders goes in the first by name;
- items in the Bitwarden trash, and items deleted from Bitwarden, go to the
  KeePass recycle bin. Nothing is ever deleted from the file.

Each item becomes one entry: username, password, URLs (extra ones as
KeePassXC's additional URLs), TOTP (as KeePassXC's `otp`, Steam codes
included), custom fields (hidden ones protected), card, identity, SSH key and
other details as named fields, sensitive ones protected. Favorite and archived
items are tagged `Favorite` and `Archived`. The rest of the item (IDs, dates,
field types...) is kept in the entry's plugin data, so the file holds the
whole item. Passkeys are not mirrored as KeePassXC passkeys yet.

Attachments become the entry's attachments, decrypted (two with the same name
become `name.txt` and `name (2).txt`). An attachment is downloaded, or read
from the archive, only when the entry does not hold it yet: Bitwarden never
changes a file, it only adds and deletes them. One that cannot be loaded (a
failed download, or missing from an archive made with `--no-attachments`)
leaves the entry with the copy it had, if any. KeePass keeps the whole file in
memory, attachments included.

**Website icons.** With `--download-icons-from`, login entries get the icon
Bitwarden shows for their first URI, and the mirror's group gets the server's
own icon. They come from the icons service you name: `us`
(`icons.bitwarden.net`), `eu` (`icons.bitwarden.eu`), or the `https` URL of a
self-hosted server (`<server>/icons`). As with Bitwarden's "Show website
icons" setting, that service learns the host name of every website in your
vault, so no icon is fetched unless you ask, and the server recorded in an
archive is never used for this (an archive's manifest is not authenticated).
Each website is asked for only once: an icon in the file is kept, and so is the answer that a
website has none. `--fetch-missing` asks those again, and `--refetch-all`
asks every website again (slow). A website that could not be reached (offline,
say) is asked again next run. Icons are scaled down to 64 pixels at most and
stored once, however many entries share them. An icon you choose in KeePass is
left alone, and changing an icon adds nothing to the entry's history.

When an item changes, its entry keeps the previous version in its history.
Edits made in KeePass to mirrored entries, attachments included, are undone
on the next run (a warning names them, and the edit stays in the history);
entries and groups you add yourself are left alone.

| Flag                    | What it does                                                  |
|-------------------------|---------------------------------------------------------------|
| `--from`                | read the vault from this archive instead of the server        |
| `--to`                  | the KeePass file to create or update (default above)          |
| `--group`               | put the mirror in this group instead of at the top level      |
| `--dry-run`             | list what would change, without writing anything              |
| `--download-icons-from` | fetch website icons from `us`, `eu` or an `https` server URL  |
| `--fetch-missing`       | also ask again for websites that had no icon                  |
| `--refetch-all`         | fetch every website icon again (slow)                         |

`--server`, `--client-id` and `--email` work as for `backup`.

**Passwords.** The master password is asked for, then the KeePass password:
press Enter to use the master password for the file too. A new file is
encrypted with ChaCha20 and Argon2d, at least as costly to attack as your
account's own key derivation, so that reusing the master password does not
make it easier to guess. Opening an existing file whose settings are weaker
with the master password prints a warning.

Existing files must be KDBX 4, with Argon2d or AES-KDF (Argon2id cannot be
read yet: mirror into another file with `--to` rather than weakening the
file's key derivation), and their recycle bin must be on. The file is replaced in place: copy it first to keep the previous version.

Mirroring straight into your main KeePass file (with `--group`, to keep the
mirror apart from your own entries) is the simplest. If you merge a
separate mirror file into it instead, items recycled by the mirror land in a
group named `Recycle Bin` that is not your file's own recycle bin.

Exit codes: `0` success, `1` failure, `2` file written but some items or
attachments could not be decrypted or downloaded (their entries were left as
they were).

## Building

Requires Go 1.26 or later.

```console
$ go build -o bin/
$ ./bin/bwbackup --help
```

### Testing

```console
$ go test ./...
```

Tests can also check a real archive, which never goes in the repository:
set `BWBACKUP_TEST_ARCHIVE` to its path and `BWBACKUP_TEST_PASSWORD` to its
master password (`bwbackup` itself never reads a password from anywhere but
the terminal).

The server hides newer item types from clients that announce an old version, so
CI compares the version bwbackup announces with the minimums in Bitwarden's
source code. To run that check, which needs the network:

```console
$ BWBACKUP_TEST_UPSTREAM=1 go test -v -run ClientVersionUpstream ./pkg/bwclient
```

### Releasing

Push a tag such as `v0.1.0`, or `v0.2.0-rc.1` for a pre-release. The version
number comes from the tag. The tests and checks run first, and nothing is
published if one fails.
