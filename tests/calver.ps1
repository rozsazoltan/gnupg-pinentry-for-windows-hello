$ErrorActionPreference = 'Stop'
$script = "$PSScriptRoot/../scripts/calver.ps1"
$tags = 'v2026.1.9', 'v2026.1.2', 'v2026.1.011', 'v2026.1.21-beta', 'v2025.1.100', 'v2026.10.11'
if ((& $script -UtcDate '2026-01-01' -Tags $tags) -ne '2026.1.10') { throw 'Wrong next patch' }
if ((& $script -UtcDate '2026-02-01' -Tags $tags) -ne '2026.2.0') { throw 'Wrong month rollover' }
if ((& $script -UtcDate '2027-01-01' -Tags $null) -ne '2027.1.0') { throw 'Wrong initial tag' }
if ((& $script -UtcDate '2026-01-01' -Tags 'v2026.1.0') -ne '2026.1.1') { throw 'Wrong second tag' }
