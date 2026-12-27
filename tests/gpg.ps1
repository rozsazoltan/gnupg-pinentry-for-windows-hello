# Exercise GnuPG and the real session loop without opening desktop dialogs.
# Only the throwaway build gets this synthetic prompt. Never install it.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
# MSYS gpg-agent socket names must fit in sockaddr_un.
$tmp = Join-Path $root "target/$([guid]::NewGuid().ToString('N').Substring(0,8))"
$previous = $env:GNUPGHOME
$localHome = (New-Item -ItemType Directory $tmp).FullName
$null = New-Item -ItemType Directory "$tmp/src"
$unix = Join-Path (Split-Path (Get-Command gpg).Source) 'cygpath.exe'
$testRoot = if (Test-Path $unix) { & $unix -u $tmp } else { $tmp.Replace('\','/') }
if (!$testRoot) { throw 'Cannot resolve GnuPG test directory' }
$env:GNUPGHOME = $testRoot
try {
    Copy-Item "$root/Cargo.toml","$root/Cargo.lock" $tmp
    Copy-Item "$root/src/main.rs","$root/src/session.rs" "$tmp/src"
    Copy-Item "$root/src/manage.rs" "$tmp/src"
    @'
// TUI and GPG inventory are not exercised by this integration fixture.
'@ | Set-Content "$tmp/src/gpg.rs" -Encoding utf8
    @'
use std::path::Path;
pub fn run(_: Option<&Path>) -> std::io::Result<()> { unreachable!() }
'@ | Set-Content "$tmp/src/tui.rs" -Encoding utf8
    @'
pub enum Error { Cancelled }
pub fn available() -> bool { false }
pub fn delete_key(_: &str) -> Result<bool, String> { unreachable!() }
pub fn has_key(_: &str) -> Result<bool, String> { unreachable!() }
pub fn open(_: &[u8], _: &[u8], _: &str) -> Result<crate::Secret, Error> { Err(Error::Cancelled) }
pub fn save(_: &std::path::Path, _: &[u8], _: &str) -> Result<(), String> { unreachable!() }
'@ | Set-Content "$tmp/src/hello.rs" -Encoding utf8
    @'
use crate::Secret;
pub fn ask(_: &str, _: &str, _: &str, _: bool) -> Option<(Secret, bool)> {
    let exe = std::env::current_exe().ok()?;
    std::fs::write(exe.with_extension("asked"), b"yes").ok()?;
    Some((Secret::new(b"synthetic-pfw-test".to_vec()), false))
}
pub fn message(_: &str, _: &str, _: bool) -> bool { false }
'@ | Set-Content "$tmp/src/prompt.rs" -Encoding utf8
    cargo build --offline --locked --manifest-path "$tmp/Cargo.toml" --target-dir "$tmp/build"
    if ($LASTEXITCODE) { throw 'Fixture build failed' }
    $exe = "$testRoot/build/debug/pfw.exe"
    @("pinentry-program $exe", 'no-allow-external-cache', 'extra-socket none', 'browser-socket none') |
        Set-Content "$localHome/gpg-agent.conf" -Encoding utf8
    $gpg = @('--homedir', $env:GNUPGHOME, '--no-options', '--batch')
    # Do not let PowerShell append a carriage return to the synthetic input.
    $start = [Diagnostics.ProcessStartInfo]::new((Get-Command gpg).Source)
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    foreach ($arg in ($gpg + @('--pinentry-mode','loopback','--passphrase-fd','0',
        '--quick-generate-key','Test <test@example.invalid>','ed25519','sign','1d'))) {
        $start.ArgumentList.Add($arg)
    }
    $gen = [Diagnostics.Process]::Start($start)
    $gen.StandardInput.Write("synthetic-pfw-test`n")
    $gen.StandardInput.Close()
    $gen.WaitForExit()
    if ($gen.ExitCode) { throw 'Disposable key generation failed' }
    gpgconf --homedir $env:GNUPGHOME --kill gpg-agent
    if ($LASTEXITCODE) { throw 'Could not reset disposable agent' }
    'sample' | Set-Content "$tmp/input"
    gpg @gpg --pinentry-mode ask --detach-sign "$testRoot/input"
    if ($LASTEXITCODE) { throw 'Signing through pinentry failed' }
    if (!(Test-Path "$tmp/build/debug/pfw.asked")) { throw 'The test prompt was not used' }
    gpg @gpg --verify "$testRoot/input.sig" "$testRoot/input"
    if ($LASTEXITCODE) { throw 'Invalid signature' }
} finally {
    gpgconf --homedir $env:GNUPGHOME --kill gpg-agent
    $env:GNUPGHOME = $previous
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
