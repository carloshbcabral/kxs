Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-WorkflowSourceInventory([string]$Root) {
    $files=[Collections.Generic.List[IO.FileInfo]]::new()
    $development=[Collections.Generic.List[string]]::new()
    $pending=[Collections.Generic.Stack[string]]::new();$pending.Push([IO.Path]::GetFullPath($Root))
    while($pending.Count){
        foreach($entry in [IO.Directory]::EnumerateFileSystemEntries($pending.Pop())){
            $attributes=[IO.File]::GetAttributes($entry);$name=[IO.Path]::GetFileName($entry)
            if(($attributes -band [IO.FileAttributes]::Directory) -ne 0){
                if($name -cin @('build','.tools','.gradle','.kotlin')){$development.Add($entry);continue}
                if($name -cin @('.git','.agents','graphify-out')){continue}
                if(($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Source-directory links require separate explicit admission.'}
                $pending.Push($entry)
            }else{
                if($name -ceq 'AGENTS.md'){continue}
                if(($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Source-file links require separate explicit admission.'}
                $files.Add([IO.FileInfo]::new($entry))
            }
        }
    }
    return @{files=$files.ToArray();developmentDirectories=$development.ToArray()}
}
function Get-WorkflowFileRecord([string]$Path) {
    $file=Get-Item -LiteralPath $Path
    if($file.PSIsContainer){throw 'Workflow input must be a file.'}
    return @{path=$file.FullName;bytes=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
}
function Assert-WorkflowRecord($Record) {
    $actual=Get-WorkflowFileRecord $Record.path
    if($actual.bytes -ne $Record.bytes -or $actual.sha256 -cne $Record.sha256){throw ('Workflow source/prerequisite changed: '+$Record.path)}
}
function Assert-WorkflowSourceSnapshot([string]$Root, $Records) {
    $expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
    foreach($record in $Records){
        if(![IO.Path]::IsPathFullyQualified($record.path)){throw 'Source snapshot paths must be absolute.'}
        $path=[IO.Path]::GetFullPath($record.path)
        if(!$path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or !$expected.Add($path)){throw 'Source snapshot has an outside or duplicate path.'}
        Assert-WorkflowRecord $record
    }
    $inventory=Get-WorkflowSourceInventory $Root
    $actual=[string[]]@($inventory.files | ForEach-Object FullName)
    if($actual.Count -ne $expected.Count -or !$expected.SetEquals($actual)){throw 'Source membership changed since workflow preparation.'}
}
function Resolve-WorkflowParameter($Value,[string]$CheckoutRoot) {
    if($Value -is [System.Collections.IDictionary]){
        if($Value.Count -ne 1 -or !$Value.Contains('sha256Of')){throw 'Only explicit local-file SHA256 argument derivation is supported.'}
        $path=[IO.Path]::GetFullPath([string]$Value.sha256Of)
        $prefix=[IO.Path]::GetFullPath($CheckoutRoot).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
        if(!$path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw 'Future hash inputs must belong to this isolated checkout.'}
        return (Get-WorkflowFileRecord $path).sha256
    }
    if($Value -is [array]){return ,@($Value|ForEach-Object {Resolve-WorkflowParameter $_ $CheckoutRoot})}
    if($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long]){return $Value}
    throw 'Unsupported workflow argument type.'
}
