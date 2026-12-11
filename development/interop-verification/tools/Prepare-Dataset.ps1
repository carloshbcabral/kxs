param(
    [Parameter(Mandatory)][string]$CaptureIndex,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedCaptureIndexSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory
)
. "$PSScriptRoot/Capture-Guard.ps1"
$package = Assert-Package
Require ((Hash $CaptureIndex) -ceq $ExpectedCaptureIndexSha256) 'Capture index pin differs.'
$base = Split-Path -Parent ([IO.Path]::GetFullPath($CaptureIndex))
$capture = Read-Json $CaptureIndex
$admission = Assert-Capture $capture $base
$matrix = Read-Json "$InteropRoot/matrix.json"
$rows = @(); $lines = @()
foreach ($case in $matrix.cases) {
    $pair = @{}
    foreach ($name in @('document.xml','public-key.x509')) {
        $entry = @($capture.files | Where-Object name -CEQ ($case.id+'/'+$name))
        Require ($entry.Count -eq 1) 'Captured pair missing or duplicated.'
        $pair[$name] = Resolve-Bound $entry[0] $base
    }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($pair['document.xml'].path,$settings)
    $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null
    try { $document.Load($reader) } finally { $reader.Dispose() }
    $manager = [Xml.XmlNamespaceManager]::new($document.NameTable)
    $manager.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
    $digests = $document.SelectNodes('//ds:SignedInfo/ds:Reference/ds:DigestValue',$manager)
    Require ($digests.Count -eq 1 -and [Convert]::FromBase64String($digests[0].InnerText).Length -eq 32) 'Expected one SHA-256 Reference digest.'
    $rows += @{ id = $case.id; xml = $pair['document.xml']; publicKey = $pair['public-key.x509']; expectedDigestBase64 = $digests[0].InnerText; keyAlgorithm = $case.keyAlgorithm; signatureMethodUri = $case.signatureMethodUri; canonicalizationUri = $case.canonicalizationUri; referenceUri = $case.referenceUri }
    $values = @($case.id,$case.keyAlgorithm,$case.signatureMethodUri,$case.canonicalizationUri,$case.referenceUri,$pair['document.xml'].path,$pair['public-key.x509'].path,$pair['document.xml'].sha256,$pair['public-key.x509'].sha256)
    $lines += (($values | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_)) }) -join "`t")
}
Require ($rows.Count -eq 120) 'Exactly 120 actual captured pairs required.'
$out = New-Output $DestinationDirectory
[IO.File]::WriteAllText("$out/inputs.tsv",($lines -join "`n")+"`n",[Text.UTF8Encoding]::new($false))
Save-New "$out/input-bindings.json" @{ schema = 'kxs-independent-interop-dataset-v1'; id = $capture.id; captureIndex = Record $CaptureIndex; matrix = Record "$InteropRoot/matrix.json"; package = $package; inputList = Record "$out/inputs.tsv"; rows = $rows; admittedRecords = $admission.records; scope = $admission.scope; oracleRuntime = 'HOST'; actualOracleExecution = 'NEX'; privateKeyUsed = $false; signingRecreated = $false; inputCopies = 0; releaseQualified = $false }
@{ dataset = Record "$out/input-bindings.json"; pairs = 120; expectedRows = 360; expectedBooleanChecks = 1080; expectedNegativeRuntimeDiagnostics = 840; oracleExecution = 'NEX' } | ConvertTo-Json -Depth 5
