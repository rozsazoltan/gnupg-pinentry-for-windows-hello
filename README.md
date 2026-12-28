# GnuPG Pinentry for Windows Hello

[![Windows 11](https://img.shields.io/badge/Windows-11-0078D4)](https://github.com/rozsazoltan/gnupg-pinentry-for-windows-hello/releases/latest)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

`pfw.exe` is a full GnuPG helper that runs locally, not only a prompt for signed commits.
Use `pfw tui` to list your GnuPG keys, associate them with Windows Hello, remove associations,
delete keys, or create new keys. When Git asks for a signed commit, `pfw` unlocks the signing
key with Windows Hello. It does not send the passphrase to a website or replace your GPG key.

## Get started

Use Windows 11 with Windows Hello set up (PIN, fingerprint, or face), plus GnuPG on `PATH`
(`gpg.exe` and `gpgconf.exe`). For example, the
[Git for Windows](https://gitforwindows.org/) executables include GnuPG under `usr\bin`.
Installing Git itself is optional for `pfw`; you need it only for Git commit signing, or if
you want mise to manage a portable Git for Windows executable as well.

### Install pfw with mise

Put this `pfw.toml` in the `conf.d` directory of the global [mise](https://mise.jdx.dev/)
configuration. Run `mise config ls` to see its location (for example,
`$XDG_CONFIG_HOME/mise/conf.d/pfw.toml` or `%USERPROFILE%\.config\mise\conf.d\pfw.toml`).

```toml
[tool_alias]
pfw = "github:rozsazoltan/gnupg-pinentry-for-windows-hello"
```

Then install and activate `pfw`:

```powershell
mise use -g pfw@latest
mise which pfw
```

### Optional: Install Git for Windows and pfw with mise

Skip this section if you already have GnuPG. This optional `conf.d/git.toml` installs a
portable Git for Windows executable and puts its bundled GnuPG on `PATH`. Use it instead of
the `pfw.toml` snippet above. Put it in the same global mise configuration `conf.d` directory:

```toml
[tools]
worktrunk = { version = "latest", workflow = "release.yaml", postinstall = "git-wt config plugins opencode install --yes" }

[tools."git"]
version = "latest"
asset_pattern = "PortableGit-*-64-bit.7z.exe"
format = "raw"
bin_path = "cmd" # for git.exe

postinstall = '''
$ErrorActionPreference = 'Stop'

$root = $env:MISE_TOOL_INSTALL_PATH
$stage = Join-Path $root '.portablegit-stage'

# Find downloaded archive anywhere inside install directory
$archive = Get-ChildItem -LiteralPath $root -Recurse -File -Filter 'PortableGit-*.7z.exe' |
    Select-Object -First 1

if (!$archive) { throw "PortableGit archive not found" }
if (Test-Path -LiteralPath $stage) { throw "Staging directory already exists" }

# Move archive into isolated staging directory
New-Item -ItemType Directory -Path $stage | Out-Null

$exe = Join-Path $stage $archive.Name
Move-Item -LiteralPath $archive.FullName -Destination $exe

# Extract
$process = Start-Process -FilePath $exe `
    -ArgumentList '-y -gm2' `
    -WorkingDirectory $stage `
    -Wait -PassThru

if ($process.ExitCode -ne 0) {
    throw "Extraction failed: $($process.ExitCode)"
}

$source = Join-Path $stage 'PortableGit'

# Verify extracted files
if (!(Test-Path "$source\cmd\git.exe")) {
    throw "git.exe not found after extraction"
}

if (!(Test-Path "$source\usr\bin\gpg.exe")) {
    throw "gpg.exe not found after extraction"
}

# Merge extracted directories into install root
function Move-Merge {
    param(
        [string]$From,
        [string]$To
    )

    foreach ($item in Get-ChildItem -LiteralPath $From -Force) {
        $destination = Join-Path $To $item.Name

        if ($item.PSIsContainer -and !$item.LinkType -and
            (Test-Path -LiteralPath $destination -PathType Container)) {
            Move-Merge -From $item.FullName -To $destination
            Remove-Item -LiteralPath $item.FullName -Force
        }
        elseif (Test-Path -LiteralPath $destination) {
            throw "Destination already exists: $destination"
        }
        else {
            Move-Item -LiteralPath $item.FullName -Destination $destination
        }
    }
}

Move-Merge -From $source -To $root

# Verify installation
$git = Join-Path $root 'cmd\git.exe'
$gpg = Join-Path $root 'usr\bin\gpg.exe'

if (!(Test-Path $git)) { throw "git.exe not found" }
if (!(Test-Path $gpg)) { throw "gpg.exe not found" }

& $git --version
if ($LASTEXITCODE -ne 0) { throw "Git verification failed" }

& $gpg --version
if ($LASTEXITCODE -ne 0) { throw "GPG verification failed" }

# Remove extracted staging files and downloaded archive
Remove-Item -LiteralPath $stage -Recurse -Force
'''

[env]
_.path = { path = [
    "{{ tools.git.path }}/usr/bin", # for gpg.exe
    "{{ tools.git.path }}/ucrt64/bin", # for git-ls
], tools = true, position = "append" }

[tool_alias]
git = "github:git-for-windows/git"
pfw = "github:rozsazoltan/gnupg-pinentry-for-windows-hello"
```

This installs the Git for Windows executable `cmd\git.exe` and the bundled GnuPG
`usr\bin\gpg.exe`. Then install and activate both tools:

```powershell
mise use -g git@latest pfw@latest
mise which pfw
```

### Install pfw without mise

If you do not use [mise](https://mise.jdx.dev/), download `pfw.exe` from the
[latest release](https://github.com/rozsazoltan/gnupg-pinentry-for-windows-hello/releases/latest)
and keep it in a stable folder. Verify it with the matching `SHA256SUMS` from the same
release. Use its full path in `gpg-agent.conf`, for example `C:/Tools/pfw/pfw.exe`.
Update the path manually when you replace the executable.

### Configure gpg-agent

Find the GnuPG home directory:

```powershell
gpgconf --list-dirs homedir
```

Create `gpg-agent.conf` there with the full `pfw.exe` path from `mise which pfw` or your
chosen folder, using forward slashes:

```ini
pinentry-program C:/path/to/pfw.exe
default-cache-ttl 0
max-cache-ttl 0
```

Leave `no-allow-external-cache` unset to enable Windows Hello. Update the path after
upgrading if `mise which pfw` or your chosen `pfw.exe` folder changes.

GnuPG 2.4.9 does not let `gpgconf --change-options gpg-agent` set `pinentry-program`
(it fails with `gpgconf: unknown option pinentry-program`). This PowerShell helper
updates `pinentry-program` in `gpg-agent.conf` from `mise which pfw` and preserves
other lines. Without mise, replace the `$pinentry` line with your own path:

```powershell
$gpgHome = (& gpgconf --list-dirs homedir).Trim()
if ($gpgHome -match '^/([A-Za-z])/(.*)$') {
    $gpgHome = "$($Matches[1].ToUpper()):\$($Matches[2] -replace '/', '\')"
}
$conf = Join-Path $gpgHome 'gpg-agent.conf'
$pinentry = (mise which pfw).Trim() -replace '\\', '/'
$lines = @()
if (Test-Path -LiteralPath $conf) {
    $lines = @(Get-Content -LiteralPath $conf | Where-Object { $_ -notmatch '^\s*pinentry-program(?:\s|$)' })
}
$lines += "pinentry-program $pinentry"
[System.IO.File]::WriteAllLines($conf, $lines)
```

You can set the cache TTLs from PowerShell with `gpgconf`:

```powershell
"default-cache-ttl:0:0`nmax-cache-ttl:0:0" | gpgconf --change-options gpg-agent
```

Restart the agent, then test pinentry without making a real commit:

```powershell
gpgconf --kill gpg-agent
$gpg = (Get-Command gpg).Source
'Hello World' | & $gpg --clearsign
```

Enter the passphrase and select **Remember** to encrypt it with a key protected by Windows Hello.
Approve Windows Hello to verify the key. Later prompts use Hello to unlock the saved passphrase.
GnuPG can reuse its own in-memory cache between prompts unless the cache TTLs above are `0`.
Keep your original passphrase.

Afterward, sign your next commit in a repository with staged changes:

```powershell
git commit -S
```

Run `pfw --list` to see local entries. Use `pfw --reset KEYGRIP` to forget a
saved passphrase or `pfw --delete KEYGRIP` to remove the entry and its Windows Hello key.
Both commands require confirmation. Keep your original GPG passphrase.

See [How Windows Hello works](docs/windows-hello.md) for how the local key protects
the passphrase, where records are stored, and how to forget one. For a short summary, run `pfw --help`.

## Terminal UI

Run `pfw tui` to use `pfw.exe` as a full GnuPG helper: list your keys, associate a key with
Windows Hello, remove associations, delete keys, create new keys, and manage their Windows
Hello records in one view.
The TUI uses `gpg` and `gpgconf` from `PATH` with the same `GNUPGHOME` as `pfw`.

- `a` or `Enter` associates the selected signing key. Enter your GPG passphrase in
  the normal prompt, select **Remember**, and approve Windows Hello.
- `f` forgets the saved passphrase, `x` removes the record and Windows Hello key,
  `n` creates a GPG key with separate Name and Email fields, a selectable type
  (Ed25519 or RSA 3072/4096, with or without encryption) and expiry, and `d`
  deletes a GPG primary key and its subkeys after you type its 16-character key
  ID. The Name field lists `user.name` values from Git config; pick one with
  `←`/`→` or select **Custom** to type one. The Email field lists `user.email`
  values from Git config; pick one with `←`/`→` or type a custom address. The
  default key type is marked as recommended. New passphrases must contain at
  least 8 characters and a digit or symbol. Rejected passphrases close the prompt
  with an error; press `r` in the error dialog to retry (or close it and press
  `n` to edit the form).
- `p` opens the guided GPG key publishing workflow for GitHub and GitLab:
  gitconfig signing setup, copying the public key, opening the service settings,
  optionally verifying the key email, and (with authenticated `gh`) uploading the
  key to GitHub. It warns when a no-reply key email cannot be verified by a
  service.
- `r` refreshes, `?` opens help, and `q` quits.

The recommended key type is marked with a star using a Nerd Font glyph. Install
a [Nerd Font](https://www.nerdfonts.com/) and select it as your terminal font to
show the star and other Nerd Font icons (the same font setup used for LazyGit
icons). In Windows Terminal, set `font.face` under profile defaults in
`settings.json`; in VS Code, set `terminal.integrated.fontFamily`. No extra
package or setting is needed in `pfw`.

See [Terminal UI](docs/tui.md) for the workflow and safety details. The `pfw --list`,
`--reset`, and `--delete` commands still work without the TUI.

See [Git configuration for Windows and WSL](docs/git-config.md) for a shared
layered config, system-specific GPG and credential helper paths, symlinked
configuration files, and commit/tag signing settings in both environments.

## Build and release

Run `cargo build --release --locked` on Windows. The executable is `target/release/pfw.exe`.
Maintainers run **Actions → Release** on `master` to publish `pfw.exe` and `SHA256SUMS`.
Tags use `vYYYY.M.N` in UTC, starting at `0` each month.

## License

[AGPL-3.0-or-later](LICENSE) © rozsazoltan
