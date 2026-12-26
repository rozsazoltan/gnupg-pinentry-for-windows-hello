# GnuPG Pinentry for Windows Hello

[![Windows 11](https://img.shields.io/badge/Windows-11-0078D4)](https://github.com/rozsazoltan/gnupg-pinentry-for-windows-hello/releases/latest)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

Unlock a GPG signing key with Windows Hello when Git asks for a signed commit.
`pfw.exe` runs locally. It does not send the passphrase to a website or replace your GPG key.

## Get started

Use GnuPG for Windows and a Windows Hello platform authenticator with WebAuthn PRF support.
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

Enter the passphrase and select **Remember** to create a passkey. Approve Windows Hello
for creation and encryption. Later prompts use Hello to unlock the saved passphrase.
GnuPG can reuse its own in-memory cache between prompts. Keep your original passphrase.

## Local storage

`pfw` asks the platform authenticator for a PRF result with user verification required.
It uses that result as an AES-256-GCM key. The passphrase returns to `gpg-agent` over
the pinentry pipe. Only encrypted records and public parameters go to disk.

Records use the keygrip as filename under `net.datarose.gnupg-pinentry-for-windows-hello`
in `%GNUPGHOME%` or, when unset, `%APPDATA%\gnupg`. Use an absolute local drive path.
Remove a record to forget the saved passphrase. This does not remove the Windows passkey.
Without a supported keygrip or external caching, the prompt works without saving.

## Build and release

Run `cargo build --release --locked` on Windows. The executable is `target/release/pfw.exe`.
Maintainers run **Actions → Release** on `master` to publish `pfw.exe` and `SHA256SUMS`.
Tags use `vYYYY.M.N` in UTC, starting at `0` each month.

## License

[AGPL-3.0-or-later](LICENSE) © rozsazoltan
