param(
    [Parameter(Mandatory)][string]$CollectionAssessment,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCollectionAssessmentSha256,
    [Parameter(Mandatory)][ValidateSet('INTELLIJ','JACOCO')][string]$Engine,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9][a-z0-9._-]{0,79}$')][string]$DatasetId,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [ValidateSet('IO','Normal')][string]$CollectionMode = 'IO',
    [string]$PriorCaptureIndex,
    [string]$ExpectedPriorCaptureIndexSha256,
    [string]$PriorAdapterSource,
    [string]$ExpectedPriorAdapterSha256
)
$project = [IO.Path]::GetFullPath('../..',$PSScriptRoot)
. "$project/development/interop-verification/tools/Common.ps1"
. "$PSScriptRoot/Interop-HostCapture.ps1"
Require ((Hash $CollectionAssessment) -ceq $ExpectedCollectionAssessmentSha256) 'Actual collection assessment pin differs.'
$assessment = Get-Content -LiteralPath $CollectionAssessment -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$inputPath = [IO.Path]::GetFullPath($assessment.inputs.path,(Split-Path -Parent ([IO.Path]::GetFullPath($CollectionAssessment))))
Require ((Hash $inputPath) -ceq $assessment.inputs.sha256) 'Actual collection runner manifest changed.'
$inputs = Record $inputPath
$bound = Read-Json $inputs.path
$directory = Split-Path -Parent ([IO.Path]::GetFullPath($CollectionAssessment))
$process = "$directory/processes/$Engine/ecdsa-engine167"
$capturePath = "$process/paired-engine-captures.json"
$capture = Read-Json $capturePath
$files = @(foreach ($entry in $capture.captures) {
    foreach ($name in @('document.xml','public-key.x509')) {
        $original = if ($name -ceq 'document.xml') { $entry.xml } else { $entry.publicKey }
        $file = Record $original.path
        Require ($file.sha256 -ceq $original.sha256) 'Actual captured original changed.'
        $file.name = $entry.id+'/'+$name
        $file
    }
})
$out = New-Output $DestinationDirectory
$producer = @{ schema = 'kxs-independent-interop-host-collection-capture-v1'; engine = $Engine; collectionAssessment = Record $CollectionAssessment; runnerInputs = $inputs; nativeResult = Record "$process/java/result.json"; launch = Record "$process/java/launch.json"; stdout = Record "$process/java/stdout.log"; stderr = Record "$process/java/stderr.log"; captureIndex = Record $capturePath; engineReport = Record "$directory/reports/$Engine/ecdsa-engine167.json"; productArtifact = $bound.productJar; sourceManifest = Record "$project/verification/test-inputs/source-manifest.json"; adapter = Record "$PSScriptRoot/Interop-HostCapture.ps1"; originalControllerExit = $assessment.originalControllerExit; originalControllerExitRewritten = $false; signingRecreated = $false; files = $files; oracleExecution = 'NEX' }
$producer.collectionMode = $CollectionMode
$priorArguments = @($PriorCaptureIndex,$ExpectedPriorCaptureIndexSha256,$PriorAdapterSource,$ExpectedPriorAdapterSha256)
if (@($priorArguments | Where-Object { ![string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
    Require ($CollectionMode -ceq 'IO' -and @($priorArguments | Where-Object { ![string]::IsNullOrWhiteSpace($_) }).Count -eq 4 -and $ExpectedPriorCaptureIndexSha256 -cmatch '^[a-f0-9]{64}$' -and $ExpectedPriorAdapterSha256 -cmatch '^[a-f0-9]{64}$') 'Explicit paired legacy source-before-image pins are required.'
    Require ((Hash $PriorCaptureIndex) -ceq $ExpectedPriorCaptureIndexSha256 -and (Hash $PriorAdapterSource) -ceq $ExpectedPriorAdapterSha256) 'Legacy source before-image pin differs.'
    $prior = Read-Json $PriorCaptureIndex
    $priorProducer = Resolve-Bound $prior.provenance.producerReceipt (Split-Path -Parent ([IO.Path]::GetFullPath($PriorCaptureIndex)))
    $producer.supersedes = @{ index = Record $PriorCaptureIndex; producer = $priorProducer; adapterSource = Record $PriorAdapterSource; scope = 'LEGACY_SOURCE_ONLY_IO_SUCCESSOR_SAME_NATIVE_RECEIPTS_AND_PUBLIC_BYTES'; nativeReplayed = $false }
}
Require ((Assert-InteropCollectionModeValues $producer $assessment) -ceq $CollectionMode) 'Collection mode differs from actual admission.'
Save-New "$out/producer-capture.json" $producer
$admission = Assert-InteropHostCapture "$out/producer-capture.json" $files
$index = @{ schema = 'kxs-independent-interop-capture-index-v1'; id = $DatasetId; origin = 'HOST'; files = $files; provenance = @{ producerReceipt = Record "$out/producer-capture.json" }; collectionMode = $admission.collectionMode; originalControllerExit = $admission.originalControllerExit; hostNotExecutedCase = 'EI167'; oracleExecution = 'NEX' }
Save-New "$out/capture-index.json" $index
@{ index = Record "$out/capture-index.json"; processIdentity = $admission.processIdentity; artifacts = 240; oracleExecution = 'NEX'; nativeReplay = $false } | ConvertTo-Json -Depth 6
