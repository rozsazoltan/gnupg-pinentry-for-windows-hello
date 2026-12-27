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

`gitconfig-win` and `gitconfig-wsl` include the same shared files by relative
path, then set only the platform-specific values:

```ini
# .gitconfig-win (and include.path entries in .gitconfig-wsl)
[include]
    path = ./.gitconfig-identity
[include]
    path = ./.gitconfig-global
```

Point the main Git configuration file on each side at the right entry file.
On Windows, make `%USERPROFILE%\.gitconfig` use `.gitconfig-win` and keep the
included files beside the active config file. In WSL, link the Windows files
into your home directory:

```sh
ln -sfn /mnt/c/Users/<you>/gitconfig/.gitconfig-wsl ~/.gitconfig
ln -sfn /mnt/c/Users/<you>/gitconfig/.gitconfig-global ~/.gitconfig-global
ln -sfn /mnt/c/Users/<you>/gitconfig/.gitconfig-identity ~/.gitconfig-identity
```

The extra links keep the relative `./` includes working from `$HOME` even when
`~/.gitconfig` is a symlink into the Windows drive. Keep `.gitconfig-identity`
private because it contains your name, email, and signing key fingerprint.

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
either side use the Windows GPG installation and the same keys. If you keep
`init.defaultObjectFormat = sha256` or other shared settings, put them in the
same included file as well.

## Do not share the Windows PATH with WSL

Do not append the Windows Git directories (`usr/bin`, `ucrt64/bin`, and similar)
to the WSL `PATH`. Linux commands and Windows executables can have the same
names but behave differently with paths, working directories, shells, and
arguments. Shadowing each other can produce unexpected behavior and make it
unclear which executable ran. This configuration therefore invokes only the two
required Windows executables by absolute path and leaves the rest of WSL's
`PATH` untouched.
