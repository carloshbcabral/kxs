param(
    [Parameter(Mandatory)][string]$Dataset,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedDatasetSha256,
    [Parameter(Mandatory)][string]$RuntimeManifest,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedRuntimeManifestSha256,
    [Parameter(Mandatory)][string]$DestinationDirectory,
    [ValidateRange(1,300)][int]$TimeoutSeconds = 120
)
. "$PSScriptRoot/Capture-Guard.ps1"
. "$PSScriptRoot/Validate-Observation.ps1"
. "$PSScriptRoot/Transport-Controls.ps1"
. "$InteropRoot/../../tooling/detekt-source/Warning-Policy.ps1"
$package = Assert-Package
Require ((Hash $Dataset) -ceq $ExpectedDatasetSha256 -and (Hash $RuntimeManifest) -ceq $ExpectedRuntimeManifestSha256) 'Dataset/runtime pin differs.'
$data = Read-Json $Dataset
$base = Split-Path -Parent ([IO.Path]::GetFullPath($Dataset))
Require ($data.schema -ceq 'kxs-independent-interop-dataset-v1') 'Unknown dataset binding.'
$null = Resolve-Bound $data.package $base
Require ($data.package.sha256 -ceq $package.sha256) 'Dataset was prepared by another tool package.'
$captureRecord = Resolve-Bound $data.captureIndex $base
$null = Assert-Capture (Read-Json $captureRecord.path) (Split-Path -Parent $captureRecord.path)
foreach ($record in $data.admittedRecords) { $null = Resolve-Bound $record $base }
Require ($data.matrix.sha256 -ceq (Hash "$InteropRoot/matrix.json")) 'Dataset matrix differs.'
$list = Resolve-Bound $data.inputList $base
$capture = Read-Json $captureRecord.path
$captureBase = Split-Path -Parent $captureRecord.path
$matrix = Read-Json "$InteropRoot/matrix.json"
$lines = [IO.File]::ReadAllLines($list.path,[Text.Encoding]::UTF8)
Require ($lines.Count -eq 120 -and $data.rows.Count -eq 120) 'Prepared dataset membership differs.'
for ($index=0; $index -lt 120; $index++) {
    $case = $matrix.cases[$index]; $row = $data.rows[$index]
    Require ($row.id -ceq $case.id -and $row.keyAlgorithm -ceq $case.keyAlgorithm -and $row.signatureMethodUri -ceq $case.signatureMethodUri -and $row.canonicalizationUri -ceq $case.canonicalizationUri -and $row.referenceUri -ceq $case.referenceUri) 'Prepared algorithm or ID differs from matrix.'
    foreach ($name in @('document.xml','public-key.x509')) {
        $file = @($capture.files | Where-Object name -CEQ ($case.id+'/'+$name))
        $actual = Resolve-Bound $file[0] $captureBase
        $prepared = if ($name -ceq 'document.xml') { $row.xml } else { $row.publicKey }
        Require ($prepared.path -ceq $actual.path -and $prepared.sha256 -ceq $actual.sha256 -and $prepared.bytes -eq $actual.bytes) 'Prepared original differs from admitted capture.'
    }
    $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create($row.xml.path,$settings)
    $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null
    try { $document.Load($reader) } finally { $reader.Dispose() }
    $manager = [Xml.XmlNamespaceManager]::new($document.NameTable); $manager.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
    $digests = $document.SelectNodes('//ds:SignedInfo/ds:Reference/ds:DigestValue',$manager)
    Require ($digests.Count -eq 1 -and $row.expectedDigestBase64 -ceq $digests[0].InnerText -and [Convert]::FromBase64String($row.expectedDigestBase64).Length -eq 32) 'Prepared digest differs from captured XML.'
    $values = @($case.id,$case.keyAlgorithm,$case.signatureMethodUri,$case.canonicalizationUri,$case.referenceUri,$row.xml.path,$row.publicKey.path,$row.xml.sha256,$row.publicKey.sha256)
    $expectedLine = ($values | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_)) }) -join "`t"
    Require ($lines[$index] -ceq $expectedLine) 'Prepared TSV differs from admitted bytes and matrix.'
}
$runtime = Assert-Runtime $RuntimeManifest
$out = New-Output $DestinationDirectory
$classPath = @($runtime.classesDirectory) + @($runtime.dependencies | ForEach-Object path)
$arguments = @('-Xmx256m','-XX:ActiveProcessorCount=1','-cp',($classPath -join [IO.Path]::PathSeparator),$runtime.value.entryClass,$list.path)
Save-New "$out/input-bindings.json" @{ dataset = Record $Dataset; runtime = Record $RuntimeManifest; package = $package; java = $runtime.java; arguments = $arguments; oracleRuntime = 'HOST'; scope = $data.scope }
$info = [Diagnostics.ProcessStartInfo]::new($runtime.java.path)
$info.UseShellExecute = $false; $info.CreateNoWindow = $true
$info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
$info.WorkingDirectory = $InteropRoot
foreach ($argument in $arguments) { $info.ArgumentList.Add($argument) }
foreach ($variable in @('JAVA_OPTS','GRADLE_OPTS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','JAVA_TOOL_OPTIONS','CLASSPATH')) { [void]$info.Environment.Remove($variable) }
$process = [Diagnostics.Process]::new(); $process.StartInfo = $info
$started = [DateTime]::UtcNow.ToString('o')
try {
    Require $process.Start() 'Oracle process did not start.'
    $pidOwned = $process.Id; $startTicks = $process.StartTime.ToUniversalTime().Ticks
    $stdoutTask = $process.StandardOutput.ReadToEndAsync(); $stderrTask = $process.StandardError.ReadToEndAsync()
    $finished = $process.WaitForExit($TimeoutSeconds * 1000)
    if (!$finished) {
        if (!$process.HasExited -and $process.StartTime.ToUniversalTime().Ticks -eq $startTicks) { $process.Kill($true) }
        $process.WaitForExit()
    }
    $stdout = $stdoutTask.GetAwaiter().GetResult(); $stderr = $stderrTask.GetAwaiter().GetResult()
    [IO.File]::WriteAllText("$out/stdout.log",$stdout,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText("$out/stderr.log",$stderr,[Text.UTF8Encoding]::new($false))
    $warnings = @(Get-EnabledToolWarnings ($stdout+"`n"+$stderr))
    $native = @{ schema = 'kxs-independent-interop-native-v1'; nativeExit = $process.ExitCode; exited = $true; timedOut = !$finished; pid = $pidOwned; processStartTicksUtc = $startTicks; startedUtc = $started; finishedUtc = [DateTime]::UtcNow.ToString('o'); stdout = $stdout; stderr = $stderr; warnings = $warnings; enabledWarnings = $warnings; oracleRuntime = 'HOST' }
    Save-New "$out/native.json" $native
    Require ($finished -and $native.nativeExit -eq 0) 'Oracle native process failed; raw logs retained.'
    $observation = Assert-CreationObservation -Native $native -Inputs $data -Matrix (Read-Json "$InteropRoot/matrix.json")
    Save-New "$out/observations.json" $observation
    Require $observation.allExpectedChecksPassed 'Native results differ; failed and exceptional rows retained.'
    $controls = Test-CreationTransport -Native $native -Inputs $data -Matrix (Read-Json "$InteropRoot/matrix.json")
    Save-New "$out/transport-controls.json" @{ count = 12; allRejected = $true; cases = $controls }
    Save-New "$out/assessment.json" @{ schema = 'kxs-independent-interop-assessment-v1'; passed = $true; native = Record "$out/native.json"; observations = Record "$out/observations.json"; controls = Record "$out/transport-controls.json"; bindings = Record "$out/input-bindings.json"; originalPositiveRows = 120; payloadTamperRows = 120; signedInfoTamperRows = 120; nativeBooleanChecks = 1080; expectedNegativeRuntimeDiagnostics = 840; unexpectedEnabledWarnings = 0; oracleRuntime = 'HOST'; captureScope = $data.scope; trust = 'NOT_ASSESSED'; coverage = 'NOT_ASSESSED'; releaseQualified = $false }
    @{ passed = $true; assessment = Record "$out/assessment.json" } | ConvertTo-Json -Depth 5
} finally { $process.Dispose() }
