Set-StrictMode -Version Latest
. "$PSScriptRoot/Common.ps1"
. "$PSScriptRoot/../readers/Append-AndroidContext.ps1"
. "$PSScriptRoot/../sdk-tools/Append-SdkFunctions.ps1"
function Get-AppendArtContext([string]$PreparedInputs){
    Ar-Require (![string]::IsNullOrWhiteSpace($PreparedInputs) -and [IO.Path]::IsPathFullyQualified($PreparedInputs)) 'APPEND_ART_EXPLICIT_INPUTS'
    $inputs=Get-Content -Raw $PreparedInputs|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($inputs.schema -ceq 'append-android-consumer-inputs-v1' -and [IO.Path]::IsPathFullyQualified($inputs.buildRoot)) 'APPEND_ART_INPUT_SCHEMA'
    $configPath=Join-Path $inputs.buildRoot 'art-context.json'
    $config=Get-Content -Raw $configPath|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($config.schema -ceq 'append-art-tool-context-v1') 'APPEND_ART_TOOL_CONTEXT'
    foreach($record in $config.sources){Ac-Check $record}
    Ac-Check $config.inputs
    Ar-Require ((Ac-Record $PreparedInputs).sha256 -ceq $config.inputs.sha256) 'APPEND_ART_INPUT_IDENTITY'
    Ac-Check $config.primary;$primaryGate=Get-Content -Raw $config.primary.path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($primaryGate.schema -ceq 'append-android-primary-result-v1' -and (Ar-True $primaryGate.passed) -and $primaryGate.preparation.sha256 -ceq $config.preparation.sha256 -and $primaryGate.variants -eq 2) 'APPEND_ART_PRIMARY_CURRENT_GATE'
    $packed=Get-Content -Raw $config.packaging.path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($packed.primaryReceipt.sha256 -ceq $config.primary.sha256 -and $primaryGate.compile.sha256 -ceq $packed.buildReceipt.sha256) 'APPEND_ART_PRIMARY_PACKAGING_BINDING'
    Ac-Check $primaryGate.summary;$primary=Get-Content -Raw $primaryGate.summary.path|ConvertFrom-Json -AsHashtable -DateKind String
    Ar-Require ($primary.schema -ceq 'maintained-append-android-analysis-summary-v1' -and (Ar-True $primary.passed) -and $primary.variants -eq 2 -and $primary.sources -eq 25 -and $primary.localAnalyzerExceptionStillRequired -is [bool] -and !$primary.localAnalyzerExceptionStillRequired) 'APPEND_ART_PRIMARY_CONTEXT'
    foreach($receipt in $primary.receipts){Ac-Check $receipt;$value=Get-Content -Raw $receipt.path|ConvertFrom-Json -AsHashtable -DateKind String;Ar-Require ((Ar-True $value.passed) -and $value.ownFindings -eq 0 -and $value.resolutionDiagnostics -eq 0 -and $value.warnings.Count -eq 0 -and $value.nativeExit -eq 0 -and $value.typedInputs.sha256 -ceq $packed.typedInputs.sha256) 'APPEND_ART_PRIMARY_ZERO_DIAGNOSTICS'}
    $context=Get-AppendAndroidContext $config.preparation.path $config.preparation.sha256 $config.packaging.path $config.packaging.sha256 $config.sdk.path $config.sdk.sha256
    Ar-Require ([IO.Path]::GetFullPath($context.build) -ieq [IO.Path]::GetFullPath($inputs.buildRoot)) 'APPEND_ART_BUILD_ROOT'
    $context.inputRecord=$config.inputs;$context.toolRoot=$PSScriptRoot;$context.toolProjectRoot=Split-Path -Parent $PSScriptRoot
    $context.sourceConfig=Ac-Record $configPath
    $context
}
function Save-AppendArt([string]$Path,$Value){[IO.Directory]::CreateDirectory((Split-Path -Parent $Path))|Out-Null;$stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try{$stream.Write([Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 45)+"`n"))}finally{$stream.Dispose()}}
function Normalize-AppendJson($Value){if($Value -is [Collections.IDictionary]){$ordered=[ordered]@{};$keys=[string[]]@($Value.GetEnumerator()|ForEach-Object Key);[Array]::Sort($keys,[StringComparer]::Ordinal);foreach($key in $keys){$ordered[$key]=Normalize-AppendJson $Value[$key]};return $ordered};if($Value -is [Array]){return ,@($Value|ForEach-Object{Normalize-AppendJson $_})};$Value}
function Bytes-AppendJson($Value){return ,([Text.UTF8Encoding]::new($false).GetBytes(((Normalize-AppendJson $Value)|ConvertTo-Json -Depth 45 -Compress)))}
