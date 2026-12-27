# Git configuration for Windows and WSL

Keep one Git and OpenPGP setup on Windows and let WSL use it. You do not need to
install `pfw` or copy your GPG keys into WSL. Manage keys and Windows Hello
associations on Windows with `pfw tui` or `gpg`, and make WSL's Git call the
Windows `gpg.exe` and `git-credential-manager.exe` by absolute path.

This guide keeps Git configuration files on Windows, uses separate Windows and
WSL entry files, and shares common settings through `include.path`. The examples
never add Windows directories to the WSL `PATH`.

## Keep configuration on Windows

Store the shared files and both platform entry files in one folder on Windows,
for example `C:\Users\<you>\gitconfig`:

```text
.gitconfig-win
.gitconfig-wsl
.gitconfig-global
.gitconfig-identity
```

Complete sanitized examples and installer scripts are in
[examples/gitconfig](examples/gitconfig):

- [.gitconfig-win](examples/gitconfig/.gitconfig-win) — Windows entry file
- [.gitconfig-wsl](examples/gitconfig/.gitconfig-wsl) — WSL entry file
- [.gitconfig-global](examples/gitconfig/.gitconfig-global) — shared GnuPG, credential, and Git defaults
- [.gitconfig-identity](examples/gitconfig/.gitconfig-identity) — your name, email, and signing key
- [install-windows.ps1](examples/gitconfig/install-windows.ps1) — downloads the files on Windows and links `.gitconfig`
- [install-wsl.sh](examples/gitconfig/install-wsl.sh) — links the Windows folder into WSL

Replace the placeholder paths (`C:/path/to/...`, `/mnt/c/path/to/...`,
`C:\\path\\to\\gh.exe`, `C:/Users/<you>/...`), `<you>` placeholders, identity
values, and `[safe]` example directories before use.

`gitconfig-win` and `gitconfig-wsl` include the same shared files by relative
path, then set only the platform-specific values:

```ini
# .gitconfig-win (and include.path entries in .gitconfig-wsl)
[include]
    path = gitconfig/.gitconfig-identity
[include]
    path = gitconfig/.gitconfig-global
```

Point the main Git configuration file on each side at the right entry file.

- **Windows:** make `%USERPROFILE%\.gitconfig` a symlink to `%USERPROFILE%\gitconfig\.gitconfig-win`.
- **WSL:** link `~/gitconfig` to the Windows `gitconfig` folder, then link `~/.gitconfig` to `gitconfig/.gitconfig-wsl`.

Git resolves a relative `include.path` from the directory of the active config file, not the symlink target. With this layout, the entry files include `gitconfig/.gitconfig-identity` and `gitconfig/.gitconfig-global` from `$HOME` on both Windows and WSL.

Keep `.gitconfig-identity` private because it contains your name, email, and signing key fingerprint.

### Choose your identity email

Use the same email address in `.gitconfig-identity` that your GPG key belongs to.
Every Git commit records and can publish the committer's name and email address.
If you do not want to make your primary address public, use a dedicated address
for Git and GPG instead of the address you use for banking or other sensitive accounts.

For example, GitHub provides a unique no-reply address for every account. Enable
**Keep my email addresses private** under [GitHub email settings](https://github.com/settings/emails)
to see yours. You can also derive it from your numeric account ID and username:

```powershell
gh api user --jq '"\(.id)+\(.login)@users.noreply.github.com"'
```

Create the GPG key for that address with `pfw tui` (`n`) and enter the same
address in `.gitconfig-identity`. GitHub and other services connect commits to
an account by email address. The address used by your GPG key must be verified
and associated with your GitHub account; check or add it in your email settings
and follow [GitHub's guide to associating an email with a GPG key](https://docs.github.com/en/authentication/managing-commit-signature-verification/associating-an-email-with-your-gpg-key).
A GitHub no-reply address is normally associated with the account automatically
even though it cannot receive mail.

Your name is also public in commits, but it is less sensitive than your email
address. It is a free-form field, so you can use any name you like and change it
later. Services such as GitHub link your commits through the email address, not
the displayed name.

### Run the example installers

The examples include installer scripts that download the files into `%USERPROFILE%\gitconfig` and create the links.

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\docs\examples\gitconfig\install-windows.ps1
```

The script downloads the four example files from the `master` branch into `%USERPROFILE%\gitconfig`, then creates the `%USERPROFILE%\.gitconfig` link to `.gitconfig-win`. It creates a symbolic link when Windows allows it; if creating a symlink is denied, it falls back to a hard link to the same file. Existing config files are kept unless you pass `-Force`; use `-SourceUrl` to download from another URL. An existing `.gitconfig-identity` is never overwritten, even with `-Force`, so your personal values are preserved. If a program is holding a config file, close it first.

WSL:

```sh
sh docs/examples/gitconfig/install-wsl.sh
```

The script asks Windows for `%USERPROFILE%` using `/mnt/c/Windows/System32/cmd.exe`, converts the path with `wslpath -u`, links `~/gitconfig` to that Windows folder, and links `~/.gitconfig` to `gitconfig/.gitconfig-wsl`. The automatic lookup works without adding Windows directories to the WSL `PATH`. If either symlink already points somewhere else, the script refuses to replace it unless you pass `--force`; it never replaces regular files or directories. You can pass the Windows config folder as the first argument if automatic detection is unavailable. Edit `.gitconfig-identity` with your name, email, and signing key fingerprint before signing commits.

### WSL symlink refresh

Changes made to a linked config file on Windows may not appear immediately in
WSL. The symlink content refreshes when you recreate the link or restart WSL.
This limitation affects only WSL; Windows always reads the file directly.

WSL does not receive the original file modification events from Windows by
default, even though the system is capable of sharing them. If you edit the
Windows `gitconfig` folder often and want changes to take effect without
restarting WSL, you can watch `C:\Users\<you>\gitconfig` with
[mntwatch](https://github.com/rozsazoltan-forks/mntwatch). When the folder
changes, mntwatch signals WSL to refresh the linked content.

mntwatch is optional. Git configuration changes rarely, so recreating the
symlink or restarting WSL as part of a planned change is usually enough. Do not
run mntwatch when you do not expect `gitconfig` changes or do not need them to
apply without a restart.

## Find the Windows executables

`gpg.exe` and `git-credential-manager.exe` belong to Git for Windows. Find the
Git root with mise, then build the two paths. This avoids hardcoding a machine
path. In PowerShell:

```powershell
[string]$gitRoot = (& mise where git@latest 2>$null)
$gitRoot = $gitRoot.Trim()
if (-not $gitRoot) {
    $gitRoot = Split-Path (Split-Path ((Get-Command git).Source))
}

$gpgWin = Join-Path $gitRoot 'usr\bin\gpg.exe'
$gcmWin = Join-Path $gitRoot 'ucrt64\bin\git-credential-manager.exe'

$gpgWin -replace '\\', '/'
$gcmWin -replace '\\', '/'
```

If `mise where git@latest` is empty because Git is installed outside mise, use
the executables already on `PATH` instead:

```powershell
$gpgWin = (Get-Command gpg).Source
$gcmWin = (Get-Command git-credential-manager).Source
```

Do not use `mise which gpg`; GnuPG is a file inside the Git tool installation,
not a separate mise tool.

### Convert the paths for WSL

WSL sees Windows drives under `/mnt/<drive>/...` with forward slashes. Convert
the discovered Windows paths instead of copying a path from another machine:

```powershell
function ConvertTo-WslPath([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    '/mnt/{0}/{1}' -f $full[0].ToString().ToLowerInvariant(),
        ($full.Substring(3) -replace '\\', '/')
}

ConvertTo-WslPath $gpgWin
ConvertTo-WslPath $gcmWin
```

Use those two `/mnt/...` results in `.gitconfig-wsl`. You can also convert a
Windows path from inside WSL with `wslpath -u 'C:\path\to\file.exe'` if you
already have a Windows path to convert.

You can discover `git-credential-manager.exe` directly from WSL with the full
Windows `where.exe` path and convert the result, without adding Windows
directories to `PATH`:

```sh
gcm_win=$(/mnt/c/Windows/System32/where.exe git-credential-manager.exe | head -n 1 | tr -d '\r')
wslpath -u "$gcm_win"
```

If `where.exe` returns multiple paths, it uses the first match in the Windows
`PATH`. Rerun the lookup after a Git or mise upgrade and update `.gitconfig-wsl`
if the path changed.

## Windows configuration

In `.gitconfig-win`, set `[gpg] program` to the PowerShell result for `$gpgWin`
with forward slashes, and keep the Windows credential manager:

```ini
[gpg]
    program = C:/path/to/git/usr/bin/gpg.exe

[credential]
    helper = manager
```

Replace `C:/path/to/git/usr/bin/gpg.exe` with the `$gpgWin` result from above.

Windows Git will start the Windows `gpg.exe`, which uses the Windows GnuPG home,
agent, and `pfw` pinentry. Your keys and Windows Hello records stay on Windows.

### VS Code command on Windows

The example `.gitconfig-win` calls `code` for the editor and VS Code for diffs
and merges. Make sure the VS Code `bin` directory is on `PATH`; the VS Code
installer adds it there when **Add to PATH** is selected. Verify it in
PowerShell or Git Bash:

```sh
code --version
```

If `code` is not found, either add the matching `bin` directory to `PATH`, or
replace `code` in `.gitconfig-win` with the executable's absolute path. The
User Installer executable is:

```text
C:/Users/<you>/AppData/Local/Programs/Microsoft VS Code/Code.exe
```

The System Installer executable is
`C:/Program Files/Microsoft VS Code/Code.exe`. To find the installed executable
in PowerShell:

```powershell
$vscodeExe = @(
    "$env:LOCALAPPDATA\Programs\Microsoft VS Code\Code.exe",
    "$env:ProgramFiles\Microsoft VS Code\Code.exe"
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$vscodeExe -replace '\\', '/'
```

## WSL configuration

In `.gitconfig-wsl`, set the Windows executable paths from the converted
`/mnt/...` results. The `[gpg]` path calls the same Windows `gpg.exe` used by
the Windows configuration:

```ini
[gpg]
    program = /mnt/c/path/to/git/usr/bin/gpg.exe

[credential]
    helper = "!f() { GIT_EXEC_PATH=\"$(git --exec-path)\" WSLENV=\"${WSLENV:+$WSLENV:}GIT_EXEC_PATH/wp\" exec \"/mnt/c/path/to/git/ucrt64/bin/git-credential-manager.exe\" \"$@\"; }; f"
```

Replace the `/mnt/c/path/to/git/...` paths with the results printed by
`ConvertTo-WslPath`. Keep the rest of the credential helper unchanged. It
invokes the Windows Git Credential Manager while exposing `GIT_EXEC_PATH`
through `WSLENV` for the Windows process.

WSL still uses its own Linux `git` for repository operations. Only GPG signing
and GitHub authentication call the Windows `.exe` files. No `pfw.exe` install
and no GPG secret keys are needed inside WSL.

### Expose VS Code in WSL

The example WSL config calls `code` for the editor and VS Code for diffs and
merges. When the Windows `PATH` is not shared with WSL, create a symlink from
VS Code's Windows `bin/code` script into a directory on the WSL `PATH`, for
example `~/.local/bin`. The path below is for the User Installer:

```sh
mkdir -p ~/.local/bin
ln -s "/mnt/c/Users/<you>/AppData/Local/Programs/Microsoft VS Code/bin/code" ~/.local/bin/code
```

If VS Code was installed with the System Installer, use
`/mnt/c/Program Files/Microsoft VS Code/bin/code` as the link target. Make sure
`~/.local/bin` is on `PATH`, then verify the command with `code --version`. This
exposes only the VS Code launcher, not the rest of the Windows `PATH`.

## Sign commits and tags in both environments

Put the signing switches in the shared `.gitconfig-global` so they apply on
Windows and WSL:

```ini
[commit]
    gpgsign = true
[tag]
    gpgsign = true
```

With the Windows `[gpg] program` above, `git commit -S` and `git tag -s` from
either side use the Windows GPG installation and the same keys. The shared
example also sets the defaults for new repositories:

```ini
[init]
    defaultBranch = main
    defaultObjectFormat = sha256
```

Remove `defaultObjectFormat` if you need SHA-1 repositories or your Git version
does not support it. Put any other shared settings in the same included file.

## Do not share the Windows PATH with WSL

Do not append the Windows Git directories (`usr/bin`, `ucrt64/bin`, and similar)
to the WSL `PATH`. Linux commands and Windows executables can have the same
names but behave differently with paths, working directories, shells, and
arguments. Shadowing each other can produce unexpected behavior and make it
unclear which executable ran. This configuration therefore invokes only the two
required Windows executables by absolute path and leaves the rest of WSL's
`PATH` untouched.

To disable PATH sharing, edit `/etc/wsl.conf` inside the distribution with
`sudoedit /etc/wsl.conf`, preserving any other settings, and add:

```ini
[interop]
enabled = true
appendWindowsPath = false
```

Keep `enabled = true` so WSL can still run Windows executables by their
`/mnt/...` paths. Then restart the distribution from Windows with
`wsl --terminate <distro>` or `wsl --shutdown`. New shells no longer receive
Windows directories in `PATH`.
