# How Windows Hello works

## What does Remember do?

Leave **Remember** unchecked to use your passphrase without saving it in `pfw`.
Select it to encrypt your GPG passphrase on this device with a key protected by
Windows Hello. Windows asks you to approve Windows Hello to verify the new key.

The checkbox is available only for eligible software keys when GnuPG allows
external caching and a Windows Hello platform authenticator is available.
GnuPG can still cache a passphrase in memory independently of `pfw`.

## How do I tell saved keys apart?

Each GPG keygrip gets its own Windows Hello key. The Windows Hello prompt uses
the name and long key ID from the GnuPG request when available; if unclear, it
uses the first 16 characters of the keygrip. These labels are shown in the
prompt.

These keys are not WebAuthn passkeys. They are stored in the Windows Hello
platform key provider and are managed with `pfw`, not under **Settings > Accounts >
Passkeys**.

## How is the passphrase protected?

Windows creates and stores a non-exportable RSA-2048 key for `pfw` in the
Microsoft Passport Key Storage Provider. The key requires a fresh Windows Hello
gesture for private-key operations.

For every saved record, `pfw` generates a random 256-bit file key. That key
encrypts the passphrase with AES-256-GCM, bound to the GPG keygrip. Windows
encrypts the file key with the Windows Hello-protected RSA public key. To unlock
the passphrase, Windows must first approve a fresh Windows Hello gesture so
`pfw` can decrypt the file key. Before replacing a record, `pfw` verifies that a
new key can be decrypted and matches the original.

`pfw` sends the decrypted passphrase to the local `gpg-agent` through the pinentry
pipe. It does not send the passphrase or the Windows Hello key to a website or
Git remote. GnuPG performs the signing. Keep your original passphrase for recovery.

## Where is the record, and how do I remove it?

`pfw` saves one encrypted record per key, named after its keygrip, in:

```text
%GNUPGHOME%\net.datarose.gnupg-pinentry-for-windows-hello\
```

If `GNUPGHOME` is unset or empty, the base directory is `%APPDATA%\gnupg`.
Use an absolute local drive path such as `D:/gnupg` or its Git for Windows
equivalent `/d/gnupg`. Run `gpg --list-secret-keys --with-keygrip`
to identify the matching file.

The Windows Hello key itself is held by Windows under the current Windows
user. The encrypted record contains only the wrapped file key and the encrypted
passphrase.

## How do I replace or delete a saved passphrase?

Make sure you know the original passphrase. Close active signing prompts first.
Use the same `GNUPGHOME` as GnuPG. Neither command deletes your GPG key.

For an interactive view, run `pfw tui` to list GPG keys and their saved records,
forget a record, or remove the record and Windows Hello key together; see
[Terminal UI](tui.md). The commands below work without the TUI.

- `pfw --list` shows local keygrips with an encrypted record. The record file
  exists, but that does not prove it can be unlocked.
- `pfw --reset KEYGRIP` removes the encrypted record but keeps the Windows Hello
  key. At the next passphrase prompt, enter the passphrase and select
  **Remember** to encrypt it again. Windows asks for approval again.
- `pfw --delete KEYGRIP` removes the local record and the Windows Hello key.
  If the Windows Hello key is already absent, the local record is still removed.
  If Windows cannot remove the key, the local record is kept.

Replace `KEYGRIP` with the full 40-digit hexadecimal value. Type `YES` to
confirm a reset or deletion. Run `gpgconf --kill gpg-agent` to clear the
agent's memory cache before testing again.

If you cancel Windows Hello, `pfw` cancels that request. If Windows Hello is
unavailable or cannot decrypt a record, `pfw` falls back to asking for your GPG
passphrase. When saving fails, it reports the reason and uses the passphrase
for that request only. A newly created Windows Hello key is removed if
verification or saving fails.

Before opening a Windows Hello prompt, `pfw` waits until there has been no
keyboard or mouse input for 0.5 seconds. This avoids interrupting active typing.
If you keep typing, the prompt is delayed until you pause; keys pressed while
the system prompt is open can still cancel it.
