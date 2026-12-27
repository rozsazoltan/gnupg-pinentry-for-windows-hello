# GnuPG Pinentry for Windows Hello

[![Windows 11](https://img.shields.io/badge/Windows-11-0078D4)](https://github.com/rozsazoltan/gnupg-pinentry-for-windows-hello/releases/latest)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

Unlock a GPG signing key with Windows Hello when Git asks for a signed commit.
`pfw.exe` runs locally. It does not send the passphrase to a website or replace your GPG key.

## Get started

Use GnuPG for Windows on Windows 11 with Windows Hello set up (PIN, fingerprint, or face).
After the first release, install with [mise](https://mise.jdx.dev/) in PowerShell:

```powershell
mise use -g github:rozsazoltan/gnupg-pinentry-for-windows-hello@latest
mise which pfw
gpgconf --list-dirs homedir
```

In that directory's `gpg-agent.conf`, replace any existing `pinentry-program` line
with the absolute path printed by `mise which pfw`, using forward slashes:

```ini
pinentry-program C:/path/to/pfw.exe
```

Update the path after upgrading. Leave `no-allow-external-cache` unset to enable Windows Hello.
Restart the agent, then sign your next commit in a repository with staged changes:

```powershell
gpgconf --kill gpg-agent
git commit -S
```

Enter the passphrase and select **Remember** to encrypt it with a key protected by Windows Hello.
Approve Windows Hello to verify the key. Later prompts use Hello to unlock the saved passphrase.
GnuPG can reuse its own in-memory cache between prompts. Keep your original passphrase.

Run `pfw --list` to see local entries. Use `pfw --reset KEYGRIP` to forget a
saved passphrase or `pfw --delete KEYGRIP` to remove the entry and its Windows Hello key.
Both commands require confirmation. Keep your original GPG passphrase.

See [How Windows Hello works](docs/windows-hello.md) for how the local key protects
the passphrase, where records are stored, and how to forget one. For a short summary, run `pfw --help`.

## Terminal UI

Run `pfw tui` to manage GnuPG keys and their Windows Hello associations in one view.
The TUI uses `gpg` and `gpgconf` from `PATH` with the same `GNUPGHOME` as `pfw`.

- `a` or `Enter` associates the selected signing key. Enter your GPG passphrase in
  the normal prompt, select **Remember**, and approve Windows Hello.
- `f` forgets the saved passphrase, `x` removes the record and Windows Hello key,
  `n` creates a GPG key with separate Name and Email fields, a selectable type
  (Ed25519 or RSA 3072/4096, with or without encryption) and expiry, and `d`
  deletes a GPG primary key and its subkeys after you type its 16-character key
  ID. New passphrases must contain at least 8 characters and a digit or symbol.
  Rejected passphrases close the prompt with an error; press `r` in the error
  dialog to retry (or close it and press `n` to edit the form).
- `r` refreshes, `?` opens help, and `q` quits.

See [Terminal UI](docs/tui.md) for the workflow and safety details. The `pfw --list`,
`--reset`, and `--delete` commands still work without the TUI.

## Build and release

Run `cargo build --release --locked` on Windows. The executable is `target/release/pfw.exe`.
Maintainers run **Actions → Release** on `master` to publish `pfw.exe` and `SHA256SUMS`.
Tags use `vYYYY.M.N` in UTC, starting at `0` each month.

## License

[AGPL-3.0-or-later](LICENSE) © rozsazoltan
