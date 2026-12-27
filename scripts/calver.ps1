param([string[]]$Tags, [datetime]$UtcDate = [datetime]::UtcNow)

$month = "$($UtcDate.Year).$($UtcDate.Month)"
$prefix = [regex]::Escape("v$month.")
$next = 0
foreach ($tag in $Tags) {
    if ($tag -cmatch ('^' + $prefix + '(0|[1-9][0-9]*)$')) {
        $next = [Math]::Max($next, [int]$Matches[1] + 1)
    }
}
"$month.$next"
