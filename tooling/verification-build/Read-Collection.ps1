param(
    [Parameter(Mandatory)][string]$Inputs,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedInputSha256,
    [Parameter(Mandatory)][string]$CollectionDirectory,
    [ValidateSet('IO', 'Normal')][string]$Mode = 'IO',
    [string]$ControllerObservation,
    [string]$ParentDirectory,
    [string]$SourceArchive,
    [string]$ExpectedSourceArchiveSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$runnerInputPath=[IO.Path]::GetFullPath($Inputs)
$expectedRunnerInputHash=$ExpectedInputSha256
if((Get-FileHash -LiteralPath $runnerInputPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedRunnerInputHash){throw 'Expected generated runner manifest differs.'}
$runnerInputs=Get-Content -LiteralPath $runnerInputPath -Raw|ConvertFrom-Json
$runnerRoot=Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner'
if ($Mode -ceq 'Normal' -and (![string]::IsNullOrEmpty($SourceArchive) -or ![string]::IsNullOrEmpty($ExpectedSourceArchiveSha256) -or ![string]::IsNullOrEmpty($ControllerObservation))) { throw 'Normal admission has no source-archive or reconciliation fallback.' }
if ($Mode -ceq 'IO' -and ([string]::IsNullOrEmpty($ControllerObservation) -or ![string]::IsNullOrEmpty($ParentDirectory))) { throw 'IO reconciliation requires only the explicit original controller observation.' }
. (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
Initialize-CollectionSourceArchive $SourceArchive $ExpectedSourceArchiveSha256
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Bootstrap.ps1'))
. (Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/validators/Initialize.ps1') -ProjectRoot $runnerInputs.repositoryRoot -ReferenceAuditReport $runnerInputs.currentR70Report.path -PairedFixtureAssessment $runnerInputs.pairedFixture.assessment.path
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Checks.ps1'))
if ($Mode -ceq 'IO') {
    # Archived Full37 tooling predates the scope helpers.
    $legacyRegistry = Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs/registry.json'
    if ([IO.Path]::GetFullPath($runnerInputs.registry.path) -ine [IO.Path]::GetFullPath($legacyRegistry)) {
        throw 'Historical IO reconciliation requires the original Full37 registry.'
    }
    $coverageScope = @{ groups = 37; cases = 2209; passing = 2190 }
} else {
    Initialize-RunnerCoverageRegistry $runnerInputs $verificationRegistry
    $coverageScope = Get-RunnerCoverageScope $runnerInputs
}
$expectedGroups = $coverageScope.groups
$expectedProcessCount = 2 * $expectedGroups
$expectedReceiptCount = 4 * $expectedGroups
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Primary.ps1'))
. (Resolve-CollectionToolPath (Join-Path $runnerRoot 'Collectors.ps1'))
. (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
Install-CollectionArchiveReaders
Assert-BootstrapFiles
Assert-RunnerInputs
$output=[IO.Path]::GetFullPath($CollectionDirectory)
$destination=Join-Path $output $(if ($Mode -ceq 'Normal') { 'assessment-owned.json' } else { 'assessment-io-reconciled.json' })
Require (!(Test-Path -LiteralPath $destination)) 'Preserve the previous collection reconciliation.'
$freeze=Json (Join-Path $output 'preexecution.json')
Require ($freeze.schema -ceq 'portable-verification-run-freeze-v1' -and $freeze.phase -ceq 'Full' -and $freeze.inputs.sha256 -ceq $expectedRunnerInputHash -and (Same-PrimaryPath $freeze.inputs.path $runnerInputPath) -and $freeze.expectedProcesses -eq $expectedProcessCount -and $freeze.expectedModuleReceipts -eq $expectedReceiptCount -and !$freeze.oldTracesReused -and !$freeze.reportersExecuted) 'Existing Full collection freeze differs.'
Require (Same-PrimaryPath $output (Join-Path $runnerInputs.outputRoot ('full/'+(Split-Path -Leaf $output)))) 'Collection is outside the bound Full output root.'
foreach($pair in @(@($freeze.recipe,$runnerInputs.runnerRecipe),@($freeze.testInputs,$runnerInputs.testInputs),@($freeze.registry,$runnerInputs.registry))){Require ($pair[0].sha256 -ceq $pair[1].sha256 -and $pair[0].bytes -eq $pair[1].bytes -and (Same-PrimaryPath $pair[0].path $pair[1].path)) 'Full preexecution binding differs.'}
$groups=@($verificationRegistry.groups)
SameIds @($groups|ForEach-Object group) @($freeze.groups) $true
Require ($groups.Count -eq $expectedGroups) 'Full collection group count differs from the selected scope.'
# These explicit readback aliases match Run.ps1's collector context; no code evaluation is used.
$dataRoot=Join-Path $runnerInputs.repositoryRoot 'verification/test-inputs'
$collectionInputs=[pscustomobject]@{
    callerPools=$runnerInputs.callerPools;productJarPath=$runnerInputs.productJar.path;runtimeJars=$runnerInputs.runtimeJars;measuredClasses=$runnerInputs.measuredClasses
    originAgent=$runnerInputs.originAgent;resourceManifest=$runnerInputs.resourceManifest;intellijAgent=$runnerInputs.agents.INTELLIJ;pairedFixture=$runnerInputs.pairedFixture;envelopingInputsRoot=$dataRoot;detachedInputsRoot=Join-Path $dataRoot 'detached/assets';multireferenceInputsRoot=Join-Path $dataRoot 'multireference';multisignatureInputsRoot=Join-Path $dataRoot 'multisignature'
    legacyInputsRoot=Join-Path $dataRoot 'signatures/inputs';legacyProjectRoot=Join-Path $dataRoot 'signatures';interopDataRoot=Join-Path $dataRoot 'ecdsa-interop'
    gapFixture=[pscustomobject]@{xml=[pscustomobject]@{path=Join-Path $dataRoot 'signatures/inputs/fixtures/BASE_A2048/source.xml'};publicKey=[pscustomobject]@{path=Join-Path $dataRoot 'signatures/inputs/fixtures/A2048.public.x509'}}
    engineExpectedObservations=[pscustomobject]@{path=Join-Path $dataRoot 'matrices/ecdsa-engine167-expected.json'};engineMatrix=[pscustomobject]@{path=Join-Path $dataRoot 'matrices/ecdsa-engine167.json'};currentR70Report=$runnerInputs.currentR70Report
    creation=[pscustomobject]@{
        preservationFixtures=@([pscustomobject]@{id='BASE';path=Join-Path $dataRoot 'creation/BASE.xml'},[pscustomobject]@{id='PREFIX_SHADOW';path=Join-Path $dataRoot 'creation/PREFIX_SHADOW.xml'})
        boundaryFixture=[pscustomobject]@{path=Join-Path $dataRoot 'creation/BASE.xml'};boundaryIds=@(1..25|ForEach-Object {'CB{0:D3}' -f $_})
        keyExpected=@([pscustomobject]@{id='KP001';expected='SIGNATURE.VALUE_LIMIT'},[pscustomobject]@{id='KP002';expected='SIGNATURE.VALUE_LIMIT'},[pscustomobject]@{id='KP003';expected='XML.OUTPUT_LIMIT'})
    }
}
$nativeTools=[pscustomobject]@{jacocoAgent=$runnerInputs.agents.JACOCO}
foreach($specification in $groups){if($null -ne $specification.PSObject.Properties['sharedData']){$specification|Add-Member -NotePropertyName commonFixture -NotePropertyValue ([pscustomobject]@{data=$runnerInputs.creationSharedData;systemProperties=[pscustomobject]@{recipe=$specification.sharedData.recipe}})}}
function Readback-Record([string]$Path){$full=[IO.Path]::GetFullPath($Path);$file=Get-Item -LiteralPath (Resolve-CollectionToolPath $full);@{path=$full;bytes=$file.Length;sha256=Hash $full}}
$bound=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
function Bind-File([string]$Path){$full=[IO.Path]::GetFullPath($Path);if(!$bound.ContainsKey($full)){$bound.Add($full,(Readback-Record $full))}}
function Assert-CollectionBoundFile($Record, $VerifiedStreams) {
    Require ($null -ne $Record -and $Record.path -is [string] -and [IO.Path]::IsPathFullyQualified($Record.path)) 'An absolute bound file path is required.'
    $full = [IO.Path]::GetFullPath($Record.path)
    if (!$VerifiedStreams.ContainsKey($full)) { Assert-FileRecord $Record; return }
    $expected = $VerifiedStreams[$full]
    if ($expected.provenance.kind -cin @('VERIFIED_DETACHED_EMPTY_RESOURCE','VERIFIED_DETACHED_PROTOCOL_EMPTY_RESOURCE')) {
        Assert-FileRecord $expected.provenance.proof
        Require ($expected.body -ceq 'EMPTY' -and $Record.bytes -eq 0 -and $Record.sha256 -ceq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' -and $expected.record.bytes -eq 0 -and $Record.sha256 -ceq $expected.record.sha256 -and (Same-PrimaryPath $Record.path $expected.record.path)) 'Bound detached empty resource identity differs.'
        $file = Get-Item -LiteralPath $full
        $ancestor = $file.Directory
        while ($null -ne $ancestor) { Require (!($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Bound detached empty resource has a reparse ancestor.'; $ancestor = $ancestor.Parent }
        Require ($file -is [IO.FileInfo] -and ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and $file.Length -eq 0 -and (Hash $full) -ceq $Record.sha256) 'Bound detached empty resource bytes differ.'
        return
    }
    Require ($expected.provenance.kind -cin @('OWNED_WORKLOAD_STREAM', 'VERIFIED_RAW_PROTOCOL_STDERR', 'OWNED_PARENT_STREAM')) 'Unknown verified stream provenance.'
    Require ($Record.bytes -ge 0 -and $Record.sha256 -cmatch '^[a-f0-9]{64}$' -and $Record.bytes -eq $expected.record.bytes -and $Record.sha256 -ceq $expected.record.sha256 -and (Same-PrimaryPath $Record.path $expected.record.path)) 'Bound verified stream identity differs.'
    $file = Get-Item -LiteralPath $full
    Require ($file -is [IO.FileInfo] -and ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'A regular verified stream file is required.'
    Require ($file.Length -eq $Record.bytes -and (Hash $full) -ceq $Record.sha256 -and [IO.File]::ReadAllText($full) -ceq $expected.expectedText) 'Bound verified stream bytes/content differ from the validated source.'
}
$verifiedStreams = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
function Register-CollectionVerifiedStream([string]$Path, [string]$ExpectedText, $Provenance) {
    $record = Readback-Record $Path
    $verifiedStreams.Add([IO.Path]::GetFullPath($record.path), @{ record = $record; expectedText = $ExpectedText; provenance = $Provenance })
    Assert-CollectionBoundFile $record $verifiedStreams
}
function Register-CollectionVerifiedDetachedEmpty([string]$Path, $Provenance) {
    Require ($Provenance.kind -cin @('VERIFIED_DETACHED_EMPTY_RESOURCE','VERIFIED_DETACHED_PROTOCOL_EMPTY_RESOURCE')) 'Unknown detached empty-resource provenance.'
    $full=[IO.Path]::GetFullPath($Path)
    Require ($full.Replace('\','/') -cmatch '/portable/DD([0-9]{3})/resource\.bin$') 'Detached empty-resource path is outside a declared capture.'
    $number=[int]$Matches[1]
    Require ($number -ge 1 -and $number -le 40 -and ($number - 1) % 4 -eq 0) 'Detached empty resource differs from its predeclared body.'
    $record=Readback-Record $full
    $verifiedStreams.Add($full,@{record=$record;body='EMPTY';provenance=$Provenance})
    Assert-CollectionBoundFile $record $verifiedStreams
}
Bind-File $runnerInputs.pairedFixture.publicFixtureDeclaration.path;Bind-File $runnerInputs.pairedFixture.publicFixturePolicy.path
Bind-File $runnerInputPath;Bind-File (Join-Path $output 'preexecution.json');Bind-File $PSCommandPath;Bind-File (Join-Path $PSScriptRoot 'Read-CollectionIdentity.ps1')
Bind-File (Join-Path $PSScriptRoot 'Collection-SourceArchive.ps1')
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$processes=[Collections.Generic.List[object]]::new()
$expectedNative=[Collections.Generic.List[string]]::new();$expectedReceipts=[Collections.Generic.List[string]]::new();$expectedResources=[Collections.Generic.List[string]]::new()
$transformGroups = @($groups | Where-Object group -CEQ 'publicTransforms18')
$transformField = $freeze.PSObject.Properties['transformInputs']
Require ($transformGroups.Count -le 1 -and
    ($transformGroups.Count -eq 1) -eq ($null -ne $transformField)) 'Public transform freeze and workload differ.'
$transformInputs = $null
if ($null -ne $transformField) {
    $transformInputs = $transformField.Value
    Require ($Mode -ceq 'Normal') 'Public transform collection requires normal admission.'
    $adapter = Get-CollectorTransformAdapterPath $runnerInputs $runnerRoot
    . $adapter
    $context = Assert-TransformPublicCollectionInputs $transformGroups[0] $runnerInputs.repositoryRoot $output $transformInputs
    Bind-File $adapter
    Bind-File $context.record.path
    foreach ($file in $context.files) { Bind-File $file.path }
}
$warningPattern=[IO.File]::ReadAllText($runnerInputs.warningsPolicy.path).TrimEnd()
foreach($engine in @('INTELLIJ','JACOCO')){foreach($spec in $groups){
    $group=$spec.group;$directory=Join-Path $output ('processes/'+$engine+'/'+$group);$java=Join-Path $directory 'java'
    $launchPath=Join-Path $java 'launch.json';$resultPath=Join-Path $java 'result.json';$launch=Json $launchPath;$native=Json $resultPath
    $identity=Read-CollectionProcessIdentity $launch $native $spec.expectedNativeExit $seen
    $stdoutPath=Join-Path $java 'stdout.log';$stderrPath=Join-Path $java 'stderr.log'
    Require ([IO.File]::ReadAllText($stdoutPath) -ceq $native.stdout -and [IO.File]::ReadAllText($stderrPath) -ceq $native.stderr) 'Stored stdout/stderr differs from native process result.'
    Require (![regex]::IsMatch($native.stdout+"`n"+$native.stderr,$warningPattern,[Text.RegularExpressions.RegexOptions]::Multiline)) 'Actual native diagnostics contain a warning.'
    $extension=if($engine -ceq 'INTELLIJ'){'ic'}else{'exec'}
    $data=Join-Path $output ('native/'+$engine+'/'+$group+'.'+$extension);$resource=Join-Path $output ('resources/'+$engine+'/'+$group+'.tsv')
    $report=Join-Path $output ('reports/'+$engine+'/'+$group+'.json');$log=Join-Path $output ('reports/'+$engine+'/'+$group+'.log')
    $expectedNative.Add([IO.Path]::GetFullPath($data));$expectedResources.Add([IO.Path]::GetFullPath($resource))
    Require ((Get-Item -LiteralPath $data).Length -gt 0) 'Actual native trace absent or empty.'
    Require ([IO.File]::ReadAllText($log) -ceq ('nativeExit='+$native.nativeExit+"`n"+$native.stdout+"`n"+$native.stderr)) 'Collector log differs from native result.'
    ValidateReport $spec (Json $report) $native.nativeExit $native.stderr
    CheckResources $resource
    if($group -ceq 'enveloping92'){Require ($native.stdout -ceq '') 'Enveloping native stdout must remain empty.'}
    $transformContext = $null
    $asicHostContext = $null
    if ($group -ceq 'publicTransforms18') {
        $transformContext = Assert-TransformPublicCollectionInputs $spec $runnerInputs.repositoryRoot $output $transformInputs
        $derived = Read-TransformPublicCollectorReport $spec $transformContext $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived public transform report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'CANONICAL_WIRE_ORDERED_NATIVE_ROWS') {
        Bind-File (Join-Path $runnerInputs.repositoryRoot $spec.matrixFile.path)
        $derived = Convert-CanonicalWireDefaultsOutput $spec $native.stdout
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived canonical wire report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'SOAP_POLICY_ORDERED_NATIVE_ROWS') {
        $policyInputs = Read-SoapPublicPolicyInputs $spec $runnerInputs
        Bind-File $runnerInputs.soapArtMatrixManifest.path
        foreach ($file in $policyInputs.files) { Bind-File $file }
        $derived = Convert-SoapPublicPolicyOutput $spec $native.stdout
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived SOAP public policy report differs from actual stdout.'
    } elseif ($group -cin @('opcCertificate25', 'opcPositive4')) {
        $derived = Read-OpcPinnedCollectorReport $spec $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived OPC report differs from actual stdout.'
    } elseif ($group -ceq 'opcBranches28') {
        $profileInputs = Read-CollectorOpcBranchInputs $spec $runnerInputs
        foreach ($adapter in $profileInputs.adapters) { Bind-File $adapter }
        $contractPath = [IO.Path]::GetFullPath((Join-Path $runnerInputs.repositoryRoot $spec.matrixFile.path))
        Bind-File $contractPath
        $pin = $bound[$contractPath]
        Require ($pin.bytes -eq $spec.matrixFile.bytes -and $pin.sha256 -ceq $spec.matrixSha256) 'Bound OPC branch contract differs.'
        foreach ($fixture in $profileInputs.fixtures) {
            Bind-File $fixture.path
            $pin = $bound[$fixture.path]
            Require ($pin.bytes -eq $fixture.bytes -and $pin.sha256 -ceq $fixture.sha256) 'Bound OPC branch fixture differs.'
        }
        . $profileInputs.adapters[0]
        $derived = Read-OpcBranchReport $spec $profileInputs.contract $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived public OPC branch report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'SOAP_ART_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'Private SOAP matrix is available only to normal collection readback.'
        $profileInputs = Read-CollectorSoapArtInputs $spec $runnerInputs
        foreach ($adapter in $profileInputs.adapters) { Bind-File $adapter }
        $contract = @{
            path = Join-Path $runnerInputs.repositoryRoot $spec.matrixFile.path
            bytes = $spec.matrixFile.bytes
            sha256 = $spec.matrixSha256
        }
        foreach ($record in @($profileInputs.manifest, $contract) + $profileInputs.fixtures) {
            Bind-File $record.path
            $pin = $bound[$record.path]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound private SOAP matrix input differs.'
        }
        . $profileInputs.adapters[0]
        $derived = Read-SoapArtReport $spec $profileInputs.contract $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived public SOAP matrix report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'PRIVATE_PROFILE_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'Private profile pilots are available only to normal collection readback.'
        $profileInputs = Read-CollectorProfilePilotInputs $spec $runnerInputs
        foreach ($adapter in $profileInputs.adapters) { Bind-File $adapter }
        foreach ($record in @($profileInputs.manifest,$profileInputs.contractRecord) + $profileInputs.fixtures) {
            Bind-File $record.path
            $pin = $bound[$record.path]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound private profile pilot input differs.'
        }
        . $profileInputs.adapters[1]
        $derived = Read-PublicProfileReport $spec $profileInputs.contract $native $runnerInputs.socketDirectory $spec.group
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived private profile pilot report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'SOAP_TOKEN_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'Public SOAP token cases require normal collection readback.'
        $soapTokenInputs = Read-CollectorSoapTokenInputs $spec $runnerInputs
        foreach ($adapter in $soapTokenInputs.adapters) { Bind-File $adapter }
        $contract = @{
            path = Join-Path $runnerInputs.repositoryRoot $spec.matrixFile.path
            bytes = $spec.matrixFile.bytes; sha256 = $spec.matrixSha256
        }
        foreach ($record in @($contract) + $soapTokenInputs.fixtures) {
            Bind-File $record.path
            $pin = $bound[$record.path]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound SOAP token input differs.'
        }
        . $soapTokenInputs.adapters[1]
        $derived = Read-PublicProfileReport $spec $soapTokenInputs.contract $native $runnerInputs.socketDirectory $spec.group
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived SOAP token report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'XADES_ORDERED_NATIVE_ROWS') {
        $adapter = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/XadesPublicContract.ps1'
        . $adapter
        Bind-File $adapter
        Bind-File (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/PublicProfileContract.ps1')
        $contract = Read-XadesPublicContract $spec $runnerInputs.repositoryRoot
        Bind-File (Join-Path $runnerInputs.repositoryRoot $spec.matrixFile.path)
        foreach ($fixture in @(Read-XadesPublicFixtures $contract $runnerInputs.repositoryRoot)) {
            Bind-File $fixture.path
            $pin = $bound[$fixture.path]
            Require ($pin.bytes -eq $fixture.bytes -and $pin.sha256 -ceq $fixture.sha256) 'Bound XAdES fixture differs.'
        }
        $derived = Read-XadesPublicReport $spec $contract $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived public XAdES report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'SAML_ORDERED_NATIVE_ROWS') {
        $adapter = Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/SamlPublicContract.ps1'
        . $adapter
        Bind-File $adapter
        Bind-File (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/PublicProfileContract.ps1')
        $contract = Read-SamlPublicContract $spec $runnerInputs.repositoryRoot
        Bind-File (Join-Path $runnerInputs.repositoryRoot $spec.matrixFile.path)
        foreach ($fixture in @(Read-SamlPublicFixtures $contract $runnerInputs.repositoryRoot)) {
            Bind-File $fixture.path
            $pin = $bound[$fixture.path]
            Require ($pin.bytes -eq $fixture.bytes -and $pin.sha256 -ceq $fixture.sha256) 'Bound SAML fixture differs.'
        }
        $derived = Read-SamlPublicReport $spec $contract $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived public SAML report differs from actual stdout.'
    } elseif ($group -ceq 'signatureLimitConstructors12') {
        Require ($Mode -ceq 'Normal') 'Signature constructor readback requires normal collection.'
        $definition = Read-SignatureLimitConstructorContract $runnerInputs.repositoryRoot
        foreach ($record in $definition.files) {
            Bind-File $record.path
            $pin = $bound[$record.path]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound signature constructor input differs.'
        }
        $derived = Read-SignatureLimitConstructorReport $spec $definition $native
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived signature constructor report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'FISCAL_076_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'Fiscal 076 coverage requires normal readback.'
        $fiscalProfile076 = Read-RunnerFiscalProfile076Inputs $spec $runnerInputs
        . $fiscalProfile076.adapter.path
        foreach ($record in @($fiscalProfile076.adapter) + @($fiscalProfile076.files) + @(Read-FiscalProfile076Outputs $fiscalProfile076 $directory)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Fiscal 076 bound input or output differs.'
        }
        $derived = Read-FiscalProfile076Report $spec $fiscalProfile076 $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Fiscal 076 derived report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'FISCAL_STANDALONE_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'Fiscal standalone coverage requires normal readback.'
        $fiscalStandalone = Read-RunnerFiscalStandaloneInputs $spec $runnerInputs
        . $fiscalStandalone.adapter.path
        foreach ($record in @($fiscalStandalone.adapter) + @($fiscalStandalone.files) + @(Read-FiscalStandaloneOutputs $fiscalStandalone $directory)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Fiscal standalone bound input or output differs.'
        }
        $derived = Read-FiscalStandaloneReport $spec $fiscalStandalone $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Fiscal standalone derived report differs from actual stdout.'
    } elseif ($group -cin @('dpsPublic32','dpsPublic64')) {
        Require ($Mode -ceq 'Normal') 'DPS public coverage requires normal readback.'
        $dps = Read-RunnerDpsCoverageInputs $spec $runnerInputs
        . $dps.adapter.path
        foreach ($record in @($dps.adapter) + @($dps.files) + @(Read-DpsCoverageOutputs $dps $directory)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'DPS bound input or output differs.'
        }
        $derived = Read-DpsCoverageReport $spec $dps $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'DPS derived report differs from actual stdout.'
    } elseif ($group -ceq 'esocialPublic27') {
        Require ($Mode -ceq 'Normal') 'eSocial public coverage requires normal readback.'
        $esocial = Read-RunnerEsocialCoverageInputs $spec $runnerInputs
        . $esocial.adapter.path
        foreach ($record in @($esocial.adapter) + @($esocial.files) + @(Read-EsocialCoverageOutputs $esocial $directory)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'eSocial bound input or output differs.'
        }
        $derived = Read-EsocialCoverageReport $spec $esocial $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'eSocial derived report differs from actual stdout.'
    } elseif ($group -ceq 'reinfPublic20') {
        Require ($Mode -ceq 'Normal') 'Reinf R-1000 public coverage requires normal readback.'
        $reinf = Read-RunnerReinfCoverageInputs $spec $runnerInputs
        . $reinf.adapter.path
        foreach ($record in @($reinf.adapter) + @($reinf.files) + @(Read-ReinfCoverageOutputs $reinf $directory)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Reinf R-1000 bound input or output differs.'
        }
        $derived = Read-ReinfCoverageReport $spec $reinf $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Reinf R-1000 derived report differs from actual stdout.'
    } elseif ($group -ceq 'odfCreationPublic8') {
        Require ($Mode -ceq 'Normal') 'ODF creation public coverage requires normal readback.'
        $odfCreation = Read-RunnerOdfCreationCoverageInputs $spec $runnerInputs
        . $odfCreation.adapter.path
        foreach ($record in @($odfCreation.adapter) + @($odfCreation.files) + @(Read-OdfCreationCoverageOutputs $odfCreation $directory)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'ODF creation bound input or output differs.'
        }
        $derived = Read-OdfCreationCoverageReport $spec $odfCreation $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'ODF creation derived report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'ODF_READ_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'ODF reader collector requires normal readback.'
        $odfReadContext = Read-RunnerOdfReadInputs $spec $runnerInputs
        foreach ($record in @($odfReadContext.adapter,$odfReadContext.legacyAdapter) + @($odfReadContext.files)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound ODF reader input differs.'
        }
        . $odfReadContext.legacyAdapter.path
        . $odfReadContext.adapter.path
        $derived = Read-OdfReadReport $spec $odfReadContext $native $runnerInputs.socketDirectory $directory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived ODF reader report differs from actual stdout.'
    } elseif ((Field $spec 'collectionProtocol') -ceq 'AS4_ODF_ORDERED_NATIVE_ROWS') {
        Require ($Mode -ceq 'Normal') 'AS4/ODF collector requires normal readback.'
        $as4OdfContext = Read-RunnerAs4OdfInputs $spec $runnerInputs
        foreach ($record in @($as4OdfContext.adapter) + @($as4OdfContext.files)) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound AS4/ODF input differs.'
        }
        . $as4OdfContext.adapter.path
        $derived = Read-As4OdfReport $spec $as4OdfContext.group $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived AS4/ODF report differs from actual stdout.'
    } elseif ($group -ceq 'fiscalExpanded225') {
        Require ($Mode -ceq 'Normal') 'Fiscal collector requires normal readback.'
        $fiscalContext = Read-RunnerFiscalExpandedInputs $spec $runnerInputs
        . $fiscalContext.adapter.path
        $pins = @($fiscalContext.adapter) + @($fiscalContext.files) + @(Read-FiscalExpandedOutput (Join-Path $directory 'fiscal-work'))
        foreach ($record in $pins) {
            Bind-File $record.path
            $pin = $bound[[IO.Path]::GetFullPath($record.path)]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound fiscal input/output differs.'
        }
        $derived = Read-FiscalExpandedReport $spec $fiscalContext.binding $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived fiscal report differs from actual stdout.'
    } elseif ($group -ceq 'asicPublicHost13') {
        Require ($Mode -ceq 'Normal') 'Public ASiC host readback requires normal collection.'
        $asicHostContext = Read-RunnerAsicPublicHostInputs $spec $runnerInputs
        foreach ($record in @($asicHostContext.adapter) + @($asicHostContext.files)) {
            Bind-File $record.path
            $pin = $bound[$record.path]
            Require ($pin.bytes -eq $record.bytes -and $pin.sha256 -ceq $record.sha256) 'Bound ASiC public host input differs.'
        }
        . $asicHostContext.adapter.path
        $derived = Read-AsicPublicHostReport $spec $asicHostContext $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived ASiC public host report differs from actual stdout.'
    } elseif ($group -ceq 'publicManifest24') {
        . (Join-Path $runnerInputs.repositoryRoot 'tooling/verification-runner/ManifestPublicContract.ps1')
        $contract = Read-ManifestPublicContract $spec $runnerInputs.repositoryRoot
        foreach ($fixture in @(Read-ManifestPublicFixtures $contract $runnerInputs.repositoryRoot)) {
            Bind-File $fixture.path
            $pin = $bound[$fixture.path]
            Require ($pin.bytes -eq $fixture.bytes -and $pin.sha256 -ceq $fixture.sha256) 'Bound Manifest fixture differs.'
        }
        Assert-ManifestPublicOutput (Join-Path $directory 'manifest-work')
        $derived = Read-ManifestPublicReport $spec $native $runnerInputs.socketDirectory
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived Manifest report differs from actual stdout.'
    } elseif ($group -cin @('opc13','opc33','opcSupplemental')) {
        $derived = Convert-OpcCollectorOutput $spec $native.stdout
        Require ([IO.File]::ReadAllText($report) -ceq (($derived | ConvertTo-Json -Depth 40) + [char]10)) 'Derived OPC report differs from actual stdout.'
    } elseif(!$group.StartsWith('creation-',[StringComparison]::Ordinal) -and $group -cnotin @('ecdsa-codec165','ecdsa-engine167','enveloping92','detached192','multireference88','append42')){Require ([IO.File]::ReadAllText($report) -ceq $native.stdout) 'Generic typed report differs from actual stdout.'}
    $cp=@(Get-CallerRuntimePools $spec.callerRuntimeProfile|ForEach-Object path)+@($collectionInputs.productJarPath)+@($collectionInputs.runtimeJars|ForEach-Object path)
    $arguments=@('-Xmx256m','-XX:ActiveProcessorCount=1',('-javaagent:'+$collectionInputs.originAgent.path+'='+$collectionInputs.resourceManifest.path+'|'+$resource))
    if($engine -ceq 'INTELLIJ'){
        $options=Join-Path $directory 'intellij.options';$expressions=@($collectionInputs.measuredClasses|ForEach-Object {'^'+[regex]::Escape($_.relativePath.Substring(0,$_.relativePath.Length-6).Replace('/','.'))+'$'})
        Require ([IO.File]::ReadAllText($options) -ceq (((@($data,'false','false','false','false')+$expressions) -join "`n")+"`n")) 'Original IntelliJ options differ.'
        $arguments+=('-javaagent:'+$collectionInputs.intellijAgent.path+'='+$options);Bind-File $options
    }else{
        $includes=@($collectionInputs.measuredClasses|ForEach-Object {$_.relativePath.Substring(0,$_.relativePath.Length-6).Replace('/','.')}) -join ':'
        $arguments+=('-javaagent:'+$nativeTools.jacocoAgent.path+'=destfile='+$data+',append=false,dumponexit=true,includes='+$includes)
    }
    $common=$null
    if($spec.PSObject.Properties['commonFixture']){
        $common=Join-Path $directory 'common-data.tsv'
        $arguments+=@(('-Dkxs.coverage.fixture.expected='+$spec.commonFixture.data.path),('-Dkxs.coverage.fixture.expectedSha256='+$spec.commonFixture.data.sha256),('-Dkxs.coverage.fixture.engine='+$engine),('-Dkxs.coverage.fixture.recipe='+$spec.commonFixture.systemProperties.recipe),('-Dkxs.coverage.fixture.receipt='+$common))
        Assert-CreationContext $spec $common $native.pid $engine;Bind-File $common;Bind-File ($common+'.properties')
    }
    if($group -ceq 'ecdsa-engine167'){$arguments+=('-Dkxs.ecengine.pairedFixtureRoot='+$collectionInputs.pairedFixture.root)}
    if ((Field $spec 'collectionProtocol') -ceq 'ODF_READ_ORDERED_NATIVE_ROWS') {
        $arguments += '-Djava.io.tmpdir=' + (Get-OdfReadPlan $odfReadContext $directory).scratch
    }
    # The cumulative output directory already exists; the readback does not create it.
    $collectorArguments = if ($null -ne $transformContext) {
        Get-CollectorArguments $spec $directory $report $transformContext.root
    } elseif ($group -ceq 'creation-cumulative4') {
        Join-Path $directory 'observations'
    } else { Get-CollectorArguments $spec $directory $report -AsicHostContext $asicHostContext }
    $arguments+=@('-cp',($cp -join [IO.Path]::PathSeparator),$spec.entrypoint)+@($collectorArguments)
    $argfile=Join-Path $directory 'java.args';$encoded=@($arguments|ForEach-Object {'"'+$_.Replace('\','\\').Replace('"','\"')+'"'})
    Require ([IO.File]::ReadAllText($argfile) -ceq (($encoded -join "`n")+"`n")) 'Collector Java logical argument transport differs.'
    foreach($ownerRecord in @($launch,$native)){Require ($ownerRecord.arguments.Count -eq 1 -and $ownerRecord.arguments[0].StartsWith('@',[StringComparison]::Ordinal) -and (Same-PrimaryPath $ownerRecord.arguments[0].Substring(1) $argfile)) 'Native launch/result argument-file binding differs.'}
    Require ($launch.deadlineSeconds -eq $runnerInputs.deadlineSeconds -and $native.elapsedMilliseconds -ge 0 -and $native.elapsedMilliseconds -le $runnerInputs.deadlineSeconds*1000) 'Native process deadline differs.'
    foreach($kind in @('core','vendor')){
        $receiptPath=Join-Path $output ('receipts/'+$engine+'/'+$kind+'-'+$group+'.properties');$receipt=Properties $receiptPath;$expectedReceipts.Add([IO.Path]::GetFullPath($receiptPath))
        $expected=@{schema='coverage-receipt-v1';engine=$engine;nativeExit=[string]$native.nativeExit;corpus=$spec.matrix;identity=(Hash $runnerInputs.identities.$kind.path);data=$data;dataSha256=(Hash $data);log=$log;logSha256=(Hash $log);report=$report;reportSha256=(Hash $report);runtimeResource=$resource;runtimeResourceSha256=(Hash $resource);registrySha256=(Hash $runnerInputs.registry.path);configurationSha256=(Hash $runnerInputs.runnerRecipe.path);inputManifestSha256=$expectedRunnerInputHash;processId=[string]$native.pid;processReceipt=$resultPath;processReceiptSha256=(Hash $resultPath);stderr=$stderrPath;stderrSha256=(Hash $stderrPath)}
        if($null -ne $common){$expected.commonFixtureReceipt=$common;$expected.commonFixtureSha256=Hash $common;$expected.commonFixtureContextSha256=Hash ($common+'.properties')}
        if ($null -ne $transformContext) { $expected.transformInputsSha256 = $transformContext.record.sha256 }
        Require ($receipt.Count -eq $expected.Count) 'Module receipt field count differs.'
        foreach($key in $expected.Keys){Require ($receipt.Contains($key) -and [string]$receipt[$key] -ceq [string]$expected[$key]) ('Module receipt binding differs: '+$key)}
        Bind-File $receiptPath
    }
    foreach ($stream in @('stdout', 'stderr')) {
        $streamPath = if ($stream -ceq 'stdout') { $stdoutPath } else { $stderrPath }
        Register-CollectionVerifiedStream $streamPath $native.$stream @{ kind = 'OWNED_WORKLOAD_STREAM'; stream = $stream; launch = Readback-Record $launchPath; nativeResult = Readback-Record $resultPath; processIdentity = $identity.key }
    }
    foreach($path in @($launchPath,$resultPath,$stdoutPath,$stderrPath,$argfile,$data,$resource,$report,$log)){Bind-File $path}
    if($group.StartsWith('creation-',[StringComparison]::Ordinal)){foreach($wire in (Json $report).wireFiles){Bind-File $wire.path}}
    $processes.Add(@{engine=$engine;group=$group;pid=$identity.pid;startedUtc=$identity.startedUtc;processIdentity=$identity.key;nativeExit=$native.nativeExit;exited=$native.exited;timedOut=$native.timedOut;launch=(Readback-Record $launchPath);processReceipt=(Readback-Record $resultPath);trace=(Readback-Record $data)})
}}
foreach($pair in @(@('native',$expectedNative),@('resources',$expectedResources),@('receipts',$expectedReceipts))){
    $actual=@(Get-ChildItem -LiteralPath (Join-Path $output $pair[0]) -Recurse -File|ForEach-Object FullName)
    SameIds $actual @($pair[1]) $false
}
Require ($processes.Count -eq $expectedProcessCount -and $seen.Count -eq $expectedProcessCount -and @(Get-ChildItem -LiteralPath (Join-Path $output 'processes') -Recurse -File -Filter launch.json).Count -eq $expectedProcessCount -and @(Get-ChildItem -LiteralPath (Join-Path $output 'processes') -Recurse -File -Filter result.json).Count -eq $expectedProcessCount) 'Actual owned process pairs differ from the selected scope.'
# Recompute actual paired capture facts without calling the writer that created their indices.
foreach($engine in @('INTELLIJ','JACOCO')){
    $indexPath=Join-Path $output ('processes/'+$engine+'/ecdsa-engine167/paired-engine-captures.json');$index=Json $indexPath
    $reportRoot=Join-Path $output ('reports/'+$engine);$captureRoot=Join-Path $reportRoot 'generated';$usage=Join-Path $reportRoot 'paired-key-usage.tsv'
    $fixture=Json $runnerInputs.pairedFixture.assessment.path;$matrix=Json $collectionInputs.engineMatrix.path
    Require ($index.schema -ceq 'dev10-paired-engine-common-keys-actual-outputs-v1' -and $index.engine -ceq $engine -and $index.cases -eq 120 -and $index.generatedFiles -eq 240 -and $index.fixtureManifest.sha256 -ceq $fixture.manifest.sha256 -and $index.actualUsage.sha256 -ceq (Hash $usage) -and (Same-PrimaryPath $index.actualUsage.path $usage)) 'Paired capture index identity differs.'
    $lines=[IO.File]::ReadAllLines($usage)
    Require ($lines.Count -eq 8 -and $lines[0] -ceq ('manifestSha256'+"`t"+$fixture.manifest.sha256)) 'Paired actual manifest usage differs.'
    for($i=0;$i -lt 7;$i++){Require ($lines[$i+1] -ceq ('key'+"`t"+$fixture.expectedUseOrder[$i])) 'Paired actual key-use order differs.'}
    Require (@(Get-ChildItem -LiteralPath $captureRoot -Recurse -File).Count -eq 240) 'Paired capture directory must contain exactly240 files.'
    SameIds @($index.captures|ForEach-Object id) @(1..120|ForEach-Object {'EI{0:D3}' -f $_}) $true
    for($i=0;$i -lt 120;$i++){
        $capture=$index.captures[$i];$recipe=$matrix.rows[$i];$xml=Join-Path $captureRoot ($capture.id+'/document.xml');$key=Join-Path $captureRoot ($capture.id+'/public-key.x509')
        $keyId=if($recipe.curve -eq 0){'RSA_2048_01'}else{'EC_'+$recipe.curve+'_01'};$selected=@($fixture.keys|Where-Object id -CEQ $keyId)
        Require ($selected.Count -eq 1 -and (Same-PrimaryPath $capture.xml.path $xml) -and (Same-PrimaryPath $capture.publicKey.path $key) -and (Hash $xml) -ceq $capture.xml.sha256 -and (Hash $key) -ceq $capture.publicKey.sha256 -and $capture.publicKey.sha256 -ceq $selected[0].publicKey.sha256) 'Paired actual output/key differs.'
        $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$reader=[Xml.XmlReader]::Create($xml,$settings)
        try{$document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)}finally{$reader.Dispose()}
        $ns=[Xml.XmlNamespaceManager]::new($document.NameTable);$ns.AddNamespace('ds','http://www.w3.org/2000/09/xmldsig#')
        $values=@($document.SelectNodes('//ds:SignatureValue',$ns));Require ($values.Count -eq 1) 'Actual XML signature-value inventory differs.'
        $raw=[Convert]::FromBase64String($values[0].InnerText);$width=if($recipe.curve -eq 0){256}else{2*[int][Math]::Ceiling($recipe.curve/8.0)}
        Require ($raw.Length -eq $width -and $capture.rawSignatureBytes -eq $width -and [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant() -ceq $capture.rawSignatureSha256 -and $capture.signatureBytesNaturallyNondeterministic -eq ($recipe.curve -ne 0)) 'Actual paired signature bytes/index differ.'
        Bind-File $xml;Bind-File $key
    }
    Bind-File $usage;Bind-File $indexPath
}
$parity=Compare-PairedEngineCaptures $output
foreach ($opcSpec in @($groups | Where-Object { $_.group -cin @('opc13','opc33','opcSupplemental','opcCertificate25','opcPositive4') })) {
    $opcInputs = Read-MatchedOpcWorkloadInputs $opcSpec $output $runnerInputs.repositoryRoot
    foreach ($inputFile in $opcInputs) {
        Bind-File $inputFile.path
        $record = $bound[[IO.Path]::GetFullPath($inputFile.path)]
        Require ($record.bytes -eq $inputFile.bytes -and $record.sha256 -ceq $inputFile.sha256) 'Bound OPC synthetic input differs from the observed pair.'
        Assert-FileRecord $record
    }
}
foreach($engine in @('INTELLIJ','JACOCO')){
    $envelopingReport=Json (Join-Path $output ('reports/'+$engine+'/enveloping92.json'))
    $expectedWire=Join-Path $output ('processes/'+$engine+'/enveloping92/observations')
    Require ($envelopingReport.files.Count -eq 43 -and $envelopingReport.captures.Count -eq 20 -and (Same-PrimaryPath $envelopingReport.wireDirectory $expectedWire)) 'Enveloping actual wire inventory differs.'
    foreach($file in $envelopingReport.files){Assert-FileRecord $file;Bind-File $file.path}
    foreach($file in @($envelopingReport.fixtureManifest,$envelopingReport.actualUsage,$envelopingReport.process)){Assert-FileRecord $file;Bind-File $file.path}
}
$envelopingParity=Compare-EnvelopingEngineCaptures $output
# Validate the same detached typed reader and exact native capture paths used by collection.
foreach($engine in @('INTELLIJ','JACOCO')){
    $reportPath=Join-Path $output ('reports/'+$engine+'/detached192.json')
    $detachedReport=Json $reportPath
    $expectedWire=Join-Path $output ('processes/'+$engine+'/detached192/observations')
    Require ($detachedReport.files.Count -eq 163 -and $detachedReport.captures.Count -eq 40 -and (Same-PrimaryPath $detachedReport.wireDirectory $expectedWire)) 'Detached actual wire inventory differs.'
    foreach($file in $detachedReport.files){
        if($file.bytes -eq 0){Register-CollectionVerifiedDetachedEmpty $file.path @{kind='VERIFIED_DETACHED_EMPTY_RESOURCE';engine=$engine;proof=(Readback-Record $reportPath)}}
        else{Assert-FileRecord $file}
        Bind-File $file.path
    }
    foreach($file in @($detachedReport.fixtureManifest,$detachedReport.actualUsage,$detachedReport.process)){Assert-FileRecord $file;Bind-File $file.path}
}
$detachedParity=Compare-DetachedEngineCaptures $output
foreach($engine in @('INTELLIJ','JACOCO')){
    $reportPath=Join-Path $output ('reports/'+$engine+'/multireference88.json')
    $multiReport=Json $reportPath
    $expectedWire=Join-Path $output ('processes/'+$engine+'/multireference88/observations')
    Require ($multiReport.files.Count -eq 91 -and $multiReport.captures.Count -eq 29 -and (Same-PrimaryPath $multiReport.wireDirectory $expectedWire)) 'Multi-reference actual wire inventory differs.'
    foreach($file in @($multiReport.files)+@($multiReport.fixtureManifest,$multiReport.publicFixtureDeclaration,$multiReport.process)){Assert-FileRecord $file;Bind-File $file.path}
}
$multireferenceParity=Compare-MultiReferenceEngineCaptures $output
foreach($engine in @('INTELLIJ','JACOCO')){
    $reportPath=Join-Path $output ('reports/'+$engine+'/append42.json')
    $appendReport=Json $reportPath
    $expectedWire=Join-Path $output ('processes/'+$engine+'/append42/observations')
    Require ($appendReport.files.Count -eq 72 -and $appendReport.captures.Count -eq 17 -and $appendReport.captureSignatures -eq 34 -and $appendReport.captureReferences -eq 66 -and (Same-PrimaryPath $appendReport.wireDirectory $expectedWire)) 'Append actual wire inventory differs.'
    foreach($file in @($appendReport.files)+@($appendReport.fixtureManifest,$appendReport.publicFixtureDeclaration,$appendReport.process)){Assert-FileRecord $file;Bind-File $file.path}
}
$appendParity=Compare-AppendEngineCaptures $output
# Reapply the frozen ECDSA protocol matrix with its frozen ValidateReport implementation.
$ecPath=Join-Path $output 'ecdsa-protocol-controls-result-initial.json';$ec=Json $ecPath
$ecMatrixPath=Join-Path $dataRoot 'matrices/ecdsa-protocol-matrix-v1.json';$ecMatrix=Json $ecMatrixPath
Require ($ec.schema -ceq 'dev10-ecdsa-wire-protocol-controls-v1' -and $ec.completed -eq $true -and $ec.allPassed -eq $true -and $ec.count -eq 38 -and $ec.cases.Count -eq 38 -and $ec.positivePerLabel -eq 2 -and $ec.negativePerLabel -eq 17 -and $ec.nativeExecuted -eq $false -and $ec.cryptographicCaseCredit -eq 0 -and $ec.coverageClaims -eq 0 -and $ecMatrix.cases.Count -eq 19) 'Existing ECDSA protocol-control result differs.'
$ecReapplied=@()
foreach($engine in @('INTELLIJ','JACOCO')){foreach($case in $ecMatrix.cases){
    $source=Join-Path $output ('reports/'+$engine+'/'+$case.group+'.json');$value=Json $source
    switch($case.mutation){
        NONE {}
        MISSING {$value.cases=@($value.cases|Select-Object -SkipLast 1)}
        DUPLICATE {$value.cases[1].id=$value.cases[0].id}
        CODEC147_NEX {$value.cases[146].status='NEX'}
        PROVIDER_CHANGED {$value.providerIdentityAndOrderUnchanged=$false}
        TRUST_PROMOTED {$value.trust='VALID'}
        PRODUCT_QUALIFICATION_PROMOTED {$value.productJcaAdapterQualified=$true}
        KEYSTORE_PROMOTED {$value.cases[166].status='PASS'}
        PASS_DEMOTED {$value.cases[0].status='NEX'}
        ALL_PASSED {$value.allPassed=$true}
        COMPLETED {$value.completed=$true}
        ANDROID_PROMOTED {$value.android='PASS'}
        REFERENCES_PROMOTED {$value.independentInteropReferences='VALID'}
        WRONG_OBSERVATION {$value.cases[0].observation='SYNTHETIC_WRONG'}
        WRONG_MATRIX {$value.matrixSha256='0'*64}
        default {throw 'Unknown frozen ECDSA protocol mutation.'}
    }
    $spec=@($groups|Where-Object group -CEQ $case.group)[0];$accepted=$true;$diagnostic=$null
    try{ValidateReport $spec $value 0 ''}catch{$accepted=$false;$diagnostic=$_.Exception.Message}
    $stored=@($ec.cases|Where-Object {$_.engineLabel -ceq $engine -and $_.id -ceq $case.id})
    Require ($stored.Count -eq 1 -and $accepted -eq $case.accept -and $stored[0].expectedAccepted -eq $case.accept -and $stored[0].actualAccepted -eq $accepted -and $stored[0].diagnostic -ceq $diagnostic -and $stored[0].sourceReportSha256 -ceq (Hash $source) -and $stored[0].cryptographicCaseCredit -eq 0) 'Stored/reapplied ECDSA protocol result differs.'
    $ecReapplied+=@{engine=$engine;id=$case.id;accepted=$accepted;diagnostic=$diagnostic}
}}
Bind-File $ecPath;Bind-File $ecMatrixPath;Bind-File (Join-Path $dataRoot 'validators/Test-EcdsaProtocol.ps1')
# RAW controls already have immutable mutated JSON/stderr files. Reconstruct their mutations
# and compare to those files before passing them to the same frozen typed validator.
$rawPath=Join-Path $output 'raw150-protocol-controls-result-v3.json';$raw=Json $rawPath
$rawMatrixPath=Join-Path $dataRoot 'matrices/raw150-protocol-matrix-v3.json';$rawMatrix=Json $rawMatrixPath
Require ($raw.schema -ceq 'raw150-terminal-protocol-controls-v3' -and $raw.completed -eq $true -and $raw.allPassed -eq $true -and $raw.validatorInvocations -eq 24 -and $raw.cases.Count -eq 24 -and $raw.casesPerEngine -eq 12 -and $raw.engines -eq 2 -and $raw.JVMExecuted -eq $false -and $raw.nativeTraceReuse -eq $false -and $raw.productBehaviorExecuted -eq $false -and $raw.matrixSha256 -ceq (Hash $rawMatrixPath) -and $rawMatrix.cases.Count -eq 12) 'Existing RAW protocol-control result differs.'
$rawReapplied=@()
foreach($engine in @('INTELLIJ','JACOCO')){
    $goldenPath=Join-Path $output ('reports/'+$engine+'/raw150.json');$golden=Json $goldenPath
    $goldenError=[IO.File]::ReadAllText((Join-Path $output ('processes/'+$engine+'/raw150/java/stderr.log')))
    foreach($case in $rawMatrix.cases){
        $value=$golden|ConvertTo-Json -Depth 40|ConvertFrom-Json;$errorText=$goldenError
        switch($case.mutation){
            NONE {}
            EMPTY_STDERR {$errorText=''}
            OTHER_MESSAGE {$errorText=$errorText.Replace('The raw parser matrix retains required failing cases.','synthetic unrelated failure')}
            OTHER_FRAME {$errorText=$errorText.Replace('RawParserObservations.main','DifferentEntry.main')}
            EXTRA_CAUSE {$errorText+="`nCaused by: synthetic unrelated cause"}
            WARNING {$errorText+="`nWARNING: synthetic native diagnostic"}
            OTHER_EXCEPTION {$errorText=$errorText.Replace('java.lang.IllegalStateException','java.lang.IllegalArgumentException')}
            HIDDEN_FAILURE {@($value.cases|Where-Object status -CEQ 'FAIL')[0].status='PASS'}
            MISSING_ROW {$value.cases=@($value.cases|Select-Object -SkipLast 1)}
            ALL_PASSED {$value.allPassed=$true}
            WRONG_DIGEST {$value.observationSha256='0'*64}
            default {throw 'Unknown frozen RAW protocol mutation.'}
        }
        $caseDirectory=Join-Path $output ('raw150-protocol-controls-v3/'+$engine+'-'+$case.id);$reportPath=Join-Path $caseDirectory 'report.json';$errorPath=Join-Path $caseDirectory 'stderr.log'
        $saved=Json $reportPath
        Require (($saved|ConvertTo-Json -Depth 40 -Compress) -ceq ($value|ConvertTo-Json -Depth 40 -Compress) -and [IO.File]::ReadAllText($errorPath) -ceq $errorText) 'Stored RAW control input differs from the frozen mutation.'
        $accepted=$true;$diagnostic='';$spec=@($groups|Where-Object group -CEQ 'raw150')[0]
        try{ValidateReport $spec $saved $case.nativeExit $errorText}catch{$accepted=$false;$diagnostic=$_.Exception.Message}
        $stored=@($raw.cases|Where-Object {$_.engine -ceq $engine -and $_.id -ceq $case.id})
        Require ($stored.Count -eq 1 -and $accepted -eq $case.accepted -and $stored[0].status -ceq 'PASS' -and $stored[0].accepted -eq $accepted -and $stored[0].observedReason -ceq $diagnostic) 'Stored/reapplied RAW protocol result differs.'
        $rawReapplied+=@{engine=$engine;id=$case.id;accepted=$accepted;diagnostic=$diagnostic}
        Register-CollectionVerifiedStream $errorPath $errorText @{ kind = 'VERIFIED_RAW_PROTOCOL_STDERR'; engine = $engine; id = $case.id; mutation = $case.mutation; matrix = Readback-Record $rawMatrixPath; savedReport = Readback-Record $reportPath; goldenReport = Readback-Record $goldenPath; goldenStderr = Readback-Record (Join-Path $output ('processes/'+$engine+'/raw150/java/stderr.log')); expectedAccepted = $case.accepted; actualAccepted = $accepted; diagnostic = $diagnostic }
        Bind-File $reportPath;Bind-File $errorPath
    }
}
Bind-File $rawPath;Bind-File $rawMatrixPath;Bind-File (Join-Path $dataRoot 'validators/Test-Raw150Protocol.ps1')
Require ($ecReapplied.Count -eq 38 -and $rawReapplied.Count -eq 24) 'Exact38+24 IO protocol results are required.'
$envelopingProtocol=Assert-EnvelopingProtocolControls $output
Require ($envelopingProtocol.count -eq 52 -and $envelopingProtocol.passed -eq $true -and $envelopingProtocol.nativeExecuted -eq $false -and $envelopingProtocol.wireMutationsReappliedReadOnly -eq $true) 'Exact52 read-only enveloping protocol controls are required.'
Bind-File $envelopingProtocol.result.path
$envelopingMutationFiles=@(Get-ChildItem -LiteralPath (Join-Path $output 'enveloping-protocol-controls-initial') -Recurse -File)
Require ($envelopingMutationFiles.Count -eq 1118) 'Enveloping preserved mutation file inventory differs.'
foreach($file in $envelopingMutationFiles){Bind-File $file.FullName}
Bind-File (Join-Path $dataRoot 'validators/Enveloping-ProtocolControls.ps1')
Bind-File (Join-Path $dataRoot 'validators/Enveloping-ReportFunctions.ps1')
Bind-File (Join-Path $dataRoot 'validators/Test-EnvelopingProtocol.ps1')
$detachedProtocol=Assert-DetachedProtocolControls $output
$multireferenceProtocol=Assert-MultiReferenceProtocolControls $output
$appendProtocol=Assert-AppendProtocolControls $output
Require ($appendProtocol.count -eq 54 -and $appendProtocol.passed -eq $true -and $appendProtocol.nativeExecuted -eq $false -and $appendProtocol.wireMutationsReappliedReadOnly -eq $true) 'Exact54 readonly append protocol controls are required.'
Bind-File $appendProtocol.result.path
$appendMutationFiles=@(Get-ChildItem -LiteralPath (Join-Path $output 'append-protocol-controls-initial') -Recurse -File)
Require ($appendMutationFiles.Count -eq 2606) 'Append preserved mutation file inventory differs.'
foreach($file in $appendMutationFiles){Bind-File $file.FullName}
foreach($name in @('Append-WireFunctions.ps1','Append-ReportFunctions.ps1','Append-ProtocolControls.ps1','Test-AppendProtocol.ps1')){Bind-File (Join-Path $dataRoot ('validators/'+$name))}
Require ($multireferenceProtocol.count -eq 50 -and $multireferenceProtocol.passed -eq $true -and $multireferenceProtocol.nativeExecuted -eq $false -and $multireferenceProtocol.wireMutationsReappliedReadOnly -eq $true) 'Exact50 read-only multi-reference protocol controls are required.'
Bind-File $multireferenceProtocol.result.path
$multiMutationFiles=@(Get-ChildItem -LiteralPath (Join-Path $output 'multireference-protocol-controls-initial') -Recurse -File)
Require ($multiMutationFiles.Count -eq 2927) 'Multi-reference preserved mutation file inventory differs.'
foreach($file in $multiMutationFiles){Bind-File $file.FullName}
foreach($name in @('MultiReference-WireFunctions.ps1','MultiReference-ReportFunctions.ps1','MultiReference-ProtocolControls.ps1','Test-MultiReferenceProtocol.ps1')){Bind-File (Join-Path $dataRoot ('validators/'+$name))}
Require ($detachedProtocol.count -eq 80 -and $detachedProtocol.passed -eq $true -and $detachedProtocol.nativeExecuted -eq $false -and $detachedProtocol.wireMutationsReappliedReadOnly -eq $true) 'Exact80 read-only detached protocol controls are required.'
Bind-File $detachedProtocol.result.path
$detachedMutationFiles=@(Get-ChildItem -LiteralPath (Join-Path $output 'detached-protocol-controls-initial') -Recurse -File)
Require ($detachedMutationFiles.Count -eq 6846) 'Detached preserved mutation file inventory differs.'
foreach($file in $detachedMutationFiles){
    if($file.Length -eq 0){Register-CollectionVerifiedDetachedEmpty $file.FullName @{kind='VERIFIED_DETACHED_PROTOCOL_EMPTY_RESOURCE';proof=(Readback-Record $detachedProtocol.result.path)}}
    Bind-File $file.FullName
}
Bind-File (Join-Path $dataRoot 'validators/Detached-ProtocolControls.ps1')
Bind-File (Join-Path $dataRoot 'validators/Detached-ReportFunctions.ps1')
Bind-File (Join-Path $dataRoot 'validators/Test-DetachedProtocol.ps1')
. (Join-Path $PSScriptRoot 'Read-InputControls.ps1')
$inputControlProof=Read-VerificationInputControls $freeze.inputControls.path $freeze.inputControls.sha256 $runnerInputPath $expectedRunnerInputHash
Require ($inputControlProof.policy.sha256 -ceq $freeze.inputControlPolicy.sha256) 'Frozen input-control policy differs.'
foreach($record in @($inputControlProof.record,$inputControlProof.policy,$inputControlProof.implementation)){Bind-File $record.path}
. (Join-Path $runnerRoot 'Append-Inputs.ps1')
$appendInputControlProof=Read-AppendInputControls $freeze.appendInputControls.path $freeze.appendInputControls.sha256 $runnerInputPath $expectedRunnerInputHash
foreach($record in @($appendInputControlProof.record,$appendInputControlProof.implementation)){Bind-File $record.path}
$identityControls=Test-CollectionProcessIdentity
$pidReuse=@($processes.ToArray()|Group-Object pid|Where-Object Count -GT 1|ForEach-Object {@{pid=[int]$_.Name;distinctLaunches=@($_.Group|ForEach-Object {@{engine=$_.engine;group=$_.group;startedUtc=$_.startedUtc;processIdentity=$_.processIdentity}})}})
if ($Mode -ceq 'IO') {
Require ($pidReuse.Count -gt 0) 'This reconciliation requires observed legitimate PID reuse.'
$observation=Json $ControllerObservation
Require ($observation.schema -ceq 'external-controller-tool-result-transcription-v1' -and $observation.observedExit -eq 1 -and $observation.observedFailure -ceq 'An owned child PID was reused during this qualification window.' -and $observation.ownedParentProcessReceiptAvailable -eq $false -and $null -eq $observation.parentPid -and $observation.executionTimestampsReconstructed -eq $false -and $observation.nativeCallsReplayed -eq $false -and $observation.inputManifestSha256 -ceq $expectedRunnerInputHash -and (Same-PrimaryPath $observation.inputManifest $runnerInputPath) -and (Same-PrimaryPath $observation.collection $output) -and (Same-PrimaryPath $observation.originalCollectorScript (Join-Path $runnerRoot 'Run.ps1'))) 'Original controller failure observation differs.'
Bind-File $ControllerObservation
} else {
    Require (![string]::IsNullOrEmpty($ParentDirectory)) 'Normal admission requires the actual owned parent directory.'
    . (Join-Path $PSScriptRoot 'Common.ps1')
    . (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
    $parent = Read-CollectionParent $ParentDirectory $output
    $actualParentNative = Json $parent.result
    foreach ($stream in @('stdout', 'stderr')) {
        Register-CollectionVerifiedStream $parent[$stream] $actualParentNative.$stream @{ kind = 'OWNED_PARENT_STREAM'; stream = $stream; launch = Readback-Record $parent.launch; nativeResult = Readback-Record $parent.result; pid = $parent.pid }
    }
    foreach ($key in @('invocation', 'launch', 'result', 'stdout', 'stderr')) { Bind-File $parent[$key] }
    Bind-File (Join-Path $PSScriptRoot 'Collection-Parent.ps1')
    $rawAssessmentPath = Join-Path $output 'assessment.json'
    $rawAssessment = Json $rawAssessmentPath
    Require ($rawAssessment.schema -ceq 'portable-verification-collection-v1' -and $rawAssessment.status -ceq 'WORKLOADS_COMPLETED_PARENT_ADMISSION_PENDING' -and $rawAssessment.completed -eq $true -and $rawAssessment.collectionPassed -eq $true -and $rawAssessment.phase -ceq 'Full' -and $rawAssessment.groupsPerEngine -eq $expectedGroups -and $rawAssessment.ownedProcessIdentities -eq $expectedProcessCount -and $rawAssessment.freshTraces -eq $expectedProcessCount -and $rawAssessment.freshModuleReceipts -eq $expectedReceiptCount -and $rawAssessment.inputs.sha256 -ceq $expectedRunnerInputHash -and (Same-PrimaryPath $rawAssessment.inputs.path $runnerInputPath)) 'Actual collector completion assessment differs.'
    Require ($rawAssessment.processes.Count -eq $processes.Count) 'Collector process population differs.'
    foreach ($actualProcess in $processes) {
        $rawRows = @($rawAssessment.processes | Where-Object { $_.engine -ceq $actualProcess.engine -and $_.group -ceq $actualProcess.group })
        Require ($rawRows.Count -eq 1 -and $rawRows[0].processIdentity -ceq $actualProcess.processIdentity -and $rawRows[0].pid -eq $actualProcess.pid -and $rawRows[0].nativeExit -eq $actualProcess.nativeExit -and $rawRows[0].launch.sha256 -ceq $actualProcess.launch.sha256 -and $rawRows[0].processReceipt.sha256 -ceq $actualProcess.processReceipt.sha256) 'Collector process identity differs from actual readback.'
    }
    Require ((ConvertTo-Json -InputObject $rawAssessment.detachedParity -Depth 20 -Compress) -ceq (ConvertTo-Json -InputObject $detachedParity -Depth 20 -Compress)) 'Collector detached parity differs from actual readback.'
    Require ((ConvertTo-MultiReferenceStableJson $rawAssessment.multireferenceParity) -ceq (ConvertTo-MultiReferenceStableJson $multireferenceParity)) 'Collector multi-reference parity differs from actual readback.'
    Require ((ConvertTo-AppendStableJson $rawAssessment.appendParity) -ceq (ConvertTo-AppendStableJson $appendParity)) 'Collector append parity differs from actual readback.'
    Require ($rawAssessment.appendInputControls.sha256 -ceq $appendInputControlProof.record.sha256 -and $parent.appendInputControls.sha256 -ceq $appendInputControlProof.record.sha256) 'Collector or parent append input controls differ.'
    Require ($rawAssessment.inputControls.sha256 -ceq $inputControlProof.record.sha256 -and (Same-PrimaryPath $rawAssessment.inputControls.path $inputControlProof.record.path)) 'Collector input-controls differ from the frozen proof.'
    Require ($parent.inputControls.sha256 -ceq $inputControlProof.record.sha256) 'Parent input-controls differ from the frozen proof.'
    SameIds @($rawAssessment.hostKeyStoreNotExecuted) @('ecdsa-engine167/EI167','enveloping92/EE092','detached192/DD192','multireference88/K01','append42/K01') $true
    Bind-File $rawAssessmentPath
}
Assert-BootstrapFiles
Assert-RunnerInputs
foreach($file in $bound.Values){Assert-CollectionBoundFile $file $verifiedStreams}
$verifiedEmptyOpaqueFiles=@($verifiedStreams.Values|Where-Object {$_.provenance.kind -cin @('VERIFIED_DETACHED_EMPTY_RESOURCE','VERIFIED_DETACHED_PROTOCOL_EMPTY_RESOURCE')}|Sort-Object {$_.record.path}|ForEach-Object {@{record=$_.record;body=$_.body;provenance=$_.provenance}})
Require ($verifiedEmptyOpaqueFiles.Count -eq 436) 'Exact436 declared empty detached resource records are required.'
$assessment=@{
    schema=$(if ($Mode -ceq 'Normal') { 'portable-verification-collection-owned-v1' } else { 'portable-verification-collection-io-reconciled-v1' });status=$(if ($Mode -ceq 'Normal') { 'PARENT_ADMITTED' } else { 'IO_RECONCILED' });completed=$true;collectionPassed=$true;phase='Full'
    inputs=@{path=$runnerInputPath;sha256=$expectedRunnerInputHash};preexecution=(Readback-Record (Join-Path $output 'preexecution.json'))
    originalControllerExit=$(if ($Mode -ceq 'Normal') { 0 } else { 1 });parentReceiptOrTimestampsInvented=$false;originalControllerExitRewritten=$false
    parentOwnedProcessReceiptAvailable=($Mode -ceq 'Normal')
    readerImplementation=@{path=$PSCommandPath;bytes=(Get-Item -LiteralPath $PSCommandPath).Length;sha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()}
    processIdentityRule='PID_AND_STARTED_UTC_FROM_ACTUAL_LAUNCH';ownedProcessIdentities=$seen.Count;uniqueNumericPids=@($processes.ToArray()|ForEach-Object pid|Sort-Object -Unique).Count;legitimatePidReuse=$pidReuse;identityControls=$identityControls
    inputControls=$inputControlProof.record;inputControlPolicy=$inputControlProof.policy;inputControlCount=64;appendInputControls=$appendInputControlProof.record;appendInputControlCount=8;groupsPerEngine=$expectedGroups;processes=$processes.ToArray();freshTraces=$expectedNative.Count;freshModuleReceipts=$expectedReceipts.Count;originResourcesPerProcess=$runnerInputs.measuredClasses.Count
    ioProtocolControls=@{ecdsa=38;raw150=24;enveloping=52;detached=80;multireference=50;append=54;originalTotal=244;total=298;sourceResults=@((Readback-Record $ecPath),(Readback-Record $rawPath),(Readback-Record $envelopingProtocol.result.path),(Readback-Record $detachedProtocol.result.path),(Readback-Record $multireferenceProtocol.result.path),(Readback-Record $appendProtocol.result.path));ecdsaReapplied=$ecReapplied;raw150Reapplied=$rawReapplied;envelopingReapplied=$envelopingProtocol;detachedReapplied=$detachedProtocol;multireferenceReapplied=$multireferenceProtocol;appendReapplied=$appendProtocol;nativeExecuted=$false;cryptographicCaseCredit=0}
    parity=$parity;envelopingParity=$envelopingParity;detachedParity=$detachedParity;multireferenceParity=$multireferenceParity;appendParity=$appendParity;files=@($bound.Values|Sort-Object path);rawFailuresPreservedPerEngine=14;hostKeyStoreNotExecuted=@('ecdsa-engine167/EI167','enveloping92/EE092','detached192/DD192','multireference88/K01','append42/K01');additionalOVRowsNotExecuted=$verificationRegistry.additionalPendingOVIds
    enumeratedCasesPerEngine=$coverageScope.cases;expectedExecutablePassPerEngine=$coverageScope.passing
    verifiedEmptyOpaqueFiles=$verifiedEmptyOpaqueFiles
    newNativeProcessesStarted=0;originalArtifactsModified=$false;reportersExecuted=$false;thresholdsEvaluated=$false;allLibraryCapabilitiesPassed=$false;AndroidQualifiedByThisRun=$false;releaseQualified=$false
}
if ($Mode -ceq 'Normal') {
    $assessment.parentDirectory=$parent.directory
    $assessment.parentInvocation=Readback-Record $parent.invocation
    $assessment.parentLaunch=Readback-Record $parent.launch
    $assessment.parentProcessReceipt=Readback-Record $parent.result
    $assessment.rawCollectorAssessment=Readback-Record $rawAssessmentPath
    if ($null -ne $transformInputs) {
        $null = Assert-TransformPublicCollectionInputs $transformGroups[0] $runnerInputs.repositoryRoot $output $transformInputs
        $assessment.transformInputs = $transformInputs
    }
} else {
    $assessment.originalInvalidPidGuardFailure=$observation.observedFailure
    $assessment.originalControllerObservation=Readback-Record $ControllerObservation
    $assessment.sourceArchive=$script:CollectionArchiveRecord
}
$stream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($assessment|ConvertTo-Json -Depth 50)+"`n");$stream.Write($bytes)}finally{$stream.Dispose()}
@{status=$assessment.status;collectionPassed=$true;processes=$processes.Count;processIdentities=$seen.Count;numericPids=$assessment.uniqueNumericPids;traces=$expectedNative.Count;moduleReceipts=$expectedReceipts.Count;protocolControls=298;originalProtocolControls=244;appendProtocolControls=54;identityControls=5;nativeReplayed=$false;originalControllerExit=$assessment.originalControllerExit;reportersExecuted=$false;thresholdsEvaluated=$false;assessment=(Readback-Record $destination)}|ConvertTo-Json -Depth 8
