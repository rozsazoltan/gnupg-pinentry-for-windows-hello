# Terminal UI

`pfw tui` gives an interactive view of the GnuPG secret keys and saved Windows
Hello associations for the current user. It is optional; normal Git signing only
needs `pfw.exe` configured as the pinentry program.

Dialogs use colored borders and labels: green for normal actions and selected
choices, magenta for labels, yellow for the active field, confirmations, and
warnings, and red for errors and destructive confirmations. Publishing guides
highlight steps, commands, links, and warnings.

Run it in a terminal where `gpg` and `gpgconf` are available:

```powershell
pfw tui
```

The TUI reads the same GnuPG home as `pfw`, honoring `GNUPGHOME`. If `GNUPGHOME`
is unset or empty, both use `%APPDATA%\gnupg`. Make sure GnuPG and `pfw` select
the same keyring; for Git for Windows, an explicit local path such as
`GNUPGHOME=D:/gnupg` avoids different default homes.

## The key list

Each row is a secret primary key or subkey reported by
`gpg --with-colons --list-secret-keys --with-keygrip`:

- **Key ID** and **Type / use** show the key ID and whether it is a primary key
  or subkey, with signing, encryption, certification, or authentication roles.
- **User ID** is the primary user ID.
- **Saved** shows whether a local encrypted passphrase record exists.
- **Hello** shows whether a usable Windows Hello key exists for that keygrip.

The details panel shows the full fingerprint, keygrip, and current state for the
selected row. For a subkey it also shows a **Parent** line with the primary key ID
and full fingerprint. One keygrip can hold one saved record and one Windows Hello
key. Use `Up`/`Down` or `k`/`j`, `PageUp`/`PageDown`, and `Home`/`End` to navigate.
The footer stays on one line, lists only actions available for the selected key,
and shows the `pfw` version at the bottom right.

Only signing keys can be associated. If a key has a certification-only primary
and a separate signing subkey, select the signing subkey row.

## Associate Windows Hello (`a` or `Enter`)

Association stores a new encrypted passphrase record for the selected signing
keygrip. The TUI does not ask for or keep your GPG passphrase itself.

1. Press `a` or `Enter` on a signing key that has no saved record.
2. `pfw` clears the `gpg-agent` passphrase cache and asks `gpg` to make a test
   signature. The terminal is temporarily restored so the normal prompt can run.
3. Enter your GPG passphrase in the `pfw` prompt, select **Remember**, and approve
   Windows Hello. GnuPG must allow external caching (`no-allow-external-cache`
   must not be set).
4. GnuPG signs with the passphrase and `pfw` saves the Windows Hello-protected
   record. The TUI reloads the list and shows **Saved** and **Hello (present)**.

If the test signature succeeds but no record was created, confirm that
`pinentry-program` points to `pfw.exe` and that you selected **Remember**.
If signing or saving fails after a new record appeared, the TUI removes that new
record. Any pre-existing unused Windows Hello key for the keygrip is preserved.
Use `f` first when the row already has a saved record.

## Forget or remove associations

- `f` **Forget saved passphrase**: removes only the encrypted record. The Windows
  Hello key stays on the device and can be reused the next time you associate.
  Keep your original GPG passphrase; forgetting a record cannot recover it.
- `x` **Remove Windows Hello key**: removes the saved record and its Windows Hello
  key. If no record exists but a Windows Hello key is still present, it removes
  that unused key. If Windows Hello cannot remove the key, the record is kept.

Both actions require confirmation. They do not delete your GPG key.

## Create a GPG key (`n`)

`n` opens a form with **Name**, **Email**, key type, and expiry. Use
`Tab`/`Up`/`Down` to move between fields, `Left`/`Right` or `Space` to choose
key type and expiry, and `Enter` to advance/create. Both a name and a valid
email address are required.

The Name field lists unique valid `user.name` values read from Git config
(`git config --get-all user.name`, including includes and repository overrides)
on separate lines while Name is focused. `Left`/`Right` cycles the configured
names and **Custom**; selecting Custom clears the field so you can type another
name.

The Email field lists unique valid `user.email` values read from Git config
(`git config --get-all user.email`, including includes and repository overrides)
on separate lines while Email is focused. `Left`/`Right` cycles through the
configured addresses, the last custom address you typed, and `(empty)`; typing
still enters any custom address.

The form lists all key types with `>` marking the selection:

- **Ed25519 + cv25519 encryption** (default, recommended)
- **Ed25519 signing**
- **RSA 3072 + RSA encryption**
- **RSA 3072 signing**
- **RSA 4096 + RSA encryption**
- **RSA 4096 signing**

The recommended default is marked with ` recommended` (a Nerd Font star; see
the README for terminal font setup).

Expiry presets are **30 days** (`30d`), **3 months** (`3m`), **6 months**
(`6m`), and **1 year** (`1y`, default). Select **Custom** to type another value
such as `2027-12-31` or `0` for no expiry.

The TUI clears the agent cache and runs `gpg --generate-key -` with a parameter
file for the selected key type. GnuPG asks for the new key's passphrase and its
confirmation in its normal prompt. New passphrases need at least 8 characters
and at least one digit or symbol (spaces do not count).

`pfw` does not loop the prompt after a rejected passphrase or a repeat mismatch.
It closes the prompt and returns an error: GnuPG reports `Bad passphrase`, and
the TUI shows an **Action failed** dialog. Press `r` there to retry the same
creation (you can enter a new passphrase), or press `Enter` / `Esc` to close the
dialog and press `n` to edit the form. This avoids trapping you in repeated
Windows Security prompts and replaces GnuPG's insecure-passphrase warning.

A newly generated key starts without a saved Windows Hello record because GnuPG
does not offer **Remember** while creating it. After creation, select the key and
press `a` or `Enter` to associate Windows Hello.

The TUI does not read or keep the new passphrase. If key creation fails and a new
passphrase record appeared during the attempt, the TUI removes that new record.
GPG may print progress in the temporarily restored terminal. Failed association
actions also offer `r` to retry.

## Publish a GPG key (`p`)

`p` opens a guided workflow for publishing the selected GPG key to GitHub or
GitLab. It works for existing keys and keys newly created with `n`.

1. Press `p` on a key in the key list.
2. Select GitHub or GitLab and press `Enter`.
3. Follow the on-screen steps: configure `user.signingkey`, `commit.gpgsign`,
   and `tag.gpgsign` in the appropriate gitconfig file; press `c` to copy the
   armored public key; open the service settings with `o`; and add the key.
4. Optionally verify the key email address if it is not verified yet. Press
   `e` to open the service email settings, or use the link and menu path shown
   in the guide.
5. Verify a signed commit locally with `git log --show-signature -1` and on
   GitHub or GitLab once it shows **Verified**.

GitHub also offers `g` in the guide, which uploads the selected public key with
`gh gpg-key add`. This requires an authenticated `gh` CLI and the
`admin:gpg_key` scope; if the upload reports missing scopes, run:

```powershell
gh auth refresh -h github.com -s admin:gpg_key
```

If automatic upload is unavailable, press `c` and paste the public key manually
at `https://github.com/settings/gpg/new`, or use **Settings -> SSH and GPG keys ->
New GPG key**. GitLab uses the manual paste flow at
`https://gitlab.com/-/user_settings/gpg_keys` (**Avatar -> Edit profile -> GPG
keys -> Add new key**). The email address on the key must be verified and
associated with the service account.

If the key email is not verified yet, use the optional email check in the guide.
For GitHub open `https://github.com/settings/emails` (**Settings -> Emails**);
for GitLab open `https://gitlab.com/-/profile/emails` (**Avatar -> Edit
profile -> Emails**). Add the key email if it is missing, then complete its
verification. GitHub no-reply addresses are normally already verified.

If a key email is a no-reply address, the publish target list warns when a
service cannot verify it. A yellow square (`■`) appears next to GitLab for a
GitHub no-reply address, a yellow exclamation mark (`!`) appears next to GitHub
for a GitLab no-reply address, and both markers appear for other no-reply
addresses. The service remains selectable; the guide explains that the key can
still be added, but signed commits will not show **Verified** on that service.

## Delete a GPG key (`d`)

`d` is available only when a primary key row is selected. Subkey rows hide the
`d` hint and reject the action with a message; subkeys cannot be deleted on their
own because GnuPG deletes the whole primary key and all its subkeys together.

On a primary key, `d` deletes the whole primary key, including all subkeys, with:

```text
gpg --batch --yes --delete-secret-and-public-keys <primary-fingerprint>
```

Because this is irreversible, you must type the final 16-character primary key ID
to confirm. After GnuPG deletes the key, the TUI removes the saved passphrase
records and Windows Hello keys for the primary key and its subkeys. If local
cleanup fails, the GPG key is already gone and the TUI reports which keygrips
could not be cleaned. Make a backup first if you may need the key again.

## Other keys

- `r` reloads keys from `gpg`, local records, and Windows Hello key status.
- `?` opens in-app help; `Esc` closes dialogs.
- `q` or `Ctrl+C` quits.

Records left behind by a GPG key deleted outside the TUI are not shown in the
key list. Use `pfw --list` and `pfw --delete KEYGRIP` to clean those up.
