Set-StrictMode -Version Latest
function Write-JdkArgumentFile([string[]]$Arguments,[string]$Path) {
    if($Arguments.Count -lt 1 -or $Arguments.Count -gt 4096){throw 'Argument count exceeds the finite transport profile.'}
    if(Test-Path -LiteralPath $Path){throw 'Preserve an existing Java argument file.'}
    $lines=[Collections.Generic.List[string]]::new()
    $total=0L
    foreach($value in $Arguments){
        if($null -eq $value -or $value -cmatch '[^\x20-\x7e]'){throw 'Only the current pinned printable-ASCII argument profile is accepted.'}
        if($value.StartsWith('@',[StringComparison]::Ordinal)){throw 'Nested argument-file tokens are outside this profile.'}
        $escaped=$value.Replace('\','\\').Replace('"','\"')
        $line='"'+$escaped+'"'
        $total+=$line.Length+1
        if($total -gt 2097152){throw 'Argument-file budget exceeded.'}
        $lines.Add($line)
    }
    $content=($lines -join "`n")+"`n"
    [IO.File]::WriteAllText($Path,$content,[Text.UTF8Encoding]::new($false,$true))
    $json=ConvertTo-Json -InputObject $Arguments -Compress
    return [pscustomobject]@{path=[IO.Path]::GetFullPath($Path);sha256=(Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant();argumentCount=$Arguments.Count;logicalArgumentsSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($json))).ToLowerInvariant();encoding='UTF8_NO_BOM_PRINTABLE_ASCII';quotedOneArgumentPerLine=$true;logicalArguments=$Arguments}
}