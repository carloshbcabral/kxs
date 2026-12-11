param([Parameter(Mandatory)][string]$OriginalJar,[Parameter(Mandatory)][string]$OutputJar)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
if((Hash $OriginalJar) -cne '7eebdd4f2612cdecdf58d93d0246eff09de20d0d03b07b8d2b856a92089572be'){throw 'Original official Analysis API artifact checksum differs'}
if(Test-Path -LiteralPath $OutputJar){throw 'Preserve prior packaging output'}
$manifest=[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'analysis-api-MANIFEST.MF'))
$manifestText=[Text.Encoding]::UTF8.GetString($manifest)
if([regex]::Matches($manifestText,'(?m)^Multi-Release: true\r?$').Count -ne 1){throw 'The reviewed manifest must opt into MR exactly once'}
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutputJar)))|Out-Null
$original=[IO.Compression.ZipFile]::OpenRead($OriginalJar)
$outputStream=[IO.File]::Create($OutputJar)
$derived=[IO.Compression.ZipArchive]::new($outputStream,[IO.Compression.ZipArchiveMode]::Create,$false)
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
try {
 if($original.Entries.Count -ne 22613){throw 'Original archive entry scope differs'}
 foreach($entry in $original.Entries){
  if(!$seen.Add($entry.FullName) -or $entry.IsEncrypted -or $entry.FullName -cmatch '^META-INF/[^/]+\.(SF|RSA|DSA|EC)$'){throw 'Duplicate/encrypted/signed archive entry is outside this packaging contract'}
  $copy=$derived.CreateEntry($entry.FullName,[IO.Compression.CompressionLevel]::Optimal)
  $copy.LastWriteTime=$entry.LastWriteTime
  $copy.ExternalAttributes=$entry.ExternalAttributes
  $copy.Comment=$entry.Comment
  $target=$copy.Open()
  try{if($entry.FullName -ceq 'META-INF/MANIFEST.MF'){$target.Write($manifest)}else{$source=$entry.Open();try{$source.CopyTo($target)}finally{$source.Dispose()}}}finally{$target.Dispose()}
 }
}finally{$derived.Dispose();$outputStream.Dispose();$original.Dispose()}
[pscustomobject]@{schema='deterministic-analysis-api-mr-packaging-v1';originalSha256=(Hash $OriginalJar);outputSha256=(Hash $OutputJar);entryCount=$seen.Count;manifestOnlyPayloadChange=$true;compression='System.IO.Compression Optimal';powerShell=$PSVersionTable.PSVersion.ToString();dotnet=[Environment]::Version.ToString();originalPublisherBytesUnchanged=$true;JVMExecuted=$false}|ConvertTo-Json -Depth 5