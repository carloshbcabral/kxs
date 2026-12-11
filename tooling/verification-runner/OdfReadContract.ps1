#requires -Version 7.6

function Read-OdfReadBinding($Record, [string]$RepositoryRoot, [string]$ProductHash) {
    $null = Assert-As4OdfExternalFile $Record $RepositoryRoot
    Require ($Record.sha256 -ceq '944c632122c7a017fd146df38c3eee231fc50fd04afad9cba6f52dc475772ca4') 'Exact ODF read intake required.'
    $value = Get-Content -LiteralPath $Record.path -Raw | ConvertFrom-Json -AsHashtable
    Require ($value.schema -ceq 'private-odf-read-restoration-intake-v1' -and $value.runPassed -and
        $value.productSourceCount -eq 323 -and $value.productClassesSha256 -ceq $ProductHash -and
        $ProductHash -ceq 'fd3078a8b5343baf3a51cdb3bb2ac2c472d3eded42dded3b3e3697be433b5475' -and
        $value.productAarSha256 -ceq '9799ca9711955ebd19ffab91811601030b419d807ab07f7f115908a12885e8ca' -and
        $value.exactHostCases -eq 32 -and $value.omittedOdfCases -eq 0 -and $value.as4CasesExecuted -eq 0) 'ODF read product or case admission differs.'
    $pins = @($Record,$value.exactReadOnlyHostProof,$value.fixtureInspection)
    foreach ($pin in $pins) { $null = Assert-As4OdfExternalFile $pin $RepositoryRoot }
    $definitions = @(Get-As4OdfGroups | Where-Object name -CLike 'odf*')
    Require (($definitions.name -join '|') -ceq ($value.groups.name -join '|')) 'ODF-only group closure differs.'
    $roles = Get-As4OdfCallerRoles
    $expectedPaths = @($roles.Keys | Where-Object { $_ -cmatch '^verification/src/odf(public|internal)/' })
    Require (($expectedPaths -join '|') -ceq ($value.callerSources.path -join '|')) 'ODF-only caller group differs.'
    foreach ($caller in $value.callerSources) {
        Require ($caller.pool -ceq $roles[$caller.path]) 'ODF-only caller pool differs.'
        Assert-FileRecord @{path=Join-Path $RepositoryRoot $caller.path;sha256=$caller.sha256;bytes=$caller.bytes}
    }
    for ($i = 0; $i -lt $definitions.Count; $i++) {
        $group = $value.groups[$i]
        $definition = $definitions[$i]
        Require ($group.entrypoint -ceq $definition.entry -and $group.pool -ceq $definition.pool -and
            $group.callerRuntimeProfile -ceq $definition.profile -and $group.matrix -ceq ($definition.name+'-v1') -and
            $group.rows.Count -eq $definition.cases -and $group.fixtures.Count -eq $definition.fixtureCount -and
            $group.args.Count -eq $definition.arguments) 'ODF-only group contract differs.'
        $null = Assert-As4OdfExternalFile $group.native $RepositoryRoot
        foreach ($fixture in $group.fixtures) { $null = Assert-As4OdfExternalFile $fixture $RepositoryRoot }
        for ($row = 0; $row -lt $group.rows.Count; $row++) {
            Require ($group.rows[$row].id -ceq ('{0}{1:000}' -f $definition.prefix,($row+1)) -and
                $group.rows[$row].stdout -cmatch '\APASS [^\r\n]+\z') 'ODF read-only row differs.'
        }
    }
    return @{groups=$value.groups;definitions=$definitions;callers=$value.callerSources;pins=$pins}
}

function New-OdfReadSpec($Group, $Definition, [string]$BindingSha256) {
    $spec = New-As4OdfSpec $Group $Definition $BindingSha256
    $spec.argumentMode = 'PINNED_ODF_READ_ONLY'
    $spec.collectionProtocol = 'ODF_READ_ORDERED_NATIVE_ROWS'
    $spec
}

function Get-OdfReadPlan($Context, [string]$Directory) {
    $root = Join-Path ([IO.Path]::GetFullPath($Directory)) 'odf-read-work'
    $scratch = Join-Path $root 'tmp'
    $arguments = [string[]]@($Context.group.args)
    $copies = @(if ($Context.group.name -ceq 'odfPublicConformance22') {
        for ($index = 0; $index -lt 2; $index++) {
            $source = [IO.Path]::GetFullPath($arguments[$index])
            $target = Join-Path $root ('slot-' + $index)
            $fixtures = @($Context.group.fixtures | Where-Object { [IO.Path]::GetDirectoryName($_.path) -ieq $source })
            $count = @(19,3)[$index]
            Require ($fixtures.Count -eq $count) 'ODF conformance directory does not identify exactly its reviewed fixtures.'
            $arguments[$index] = $target
            [ordered]@{directory=$target;files=$fixtures}
        }
    })
    @{root=$root;scratch=$scratch;arguments=$arguments;copies=$copies}
}

function Invoke-OdfReadChild($Context, [string]$Directory, [string[]]$Invocation, [string]$JavaDirectory, [scriptblock]$Run) {
    $owner = Get-Item -LiteralPath $Directory -Force
    Require ($owner.PSIsContainer -and !$owner.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'ODF read requires an owned process directory.'
    $plan = Get-OdfReadPlan $Context $owner.FullName
    Require (!(Test-Path -LiteralPath $plan.root)) 'Preserve existing ODF read scratch.'
    [void][IO.Directory]::CreateDirectory($plan.scratch)
    $staged = [Collections.Generic.List[string]]::new()
    $folders = [Collections.Generic.List[string]]::new()
    try {
        foreach ($slot in $plan.copies) {
            [void][IO.Directory]::CreateDirectory($slot.directory)
            $folders.Add($slot.directory)
            foreach ($fixture in $slot.files) {
                Assert-FileRecord $fixture
                $target = Join-Path $slot.directory (Split-Path -Leaf $fixture.path)
                $staged.Add($target)
                [IO.File]::Copy($fixture.path,$target)
                Assert-FileRecord @{path=$target;bytes=$fixture.bytes;sha256=$fixture.sha256}
            }
        }
        & $Run $Invocation $JavaDirectory
    } finally {
        foreach ($path in $staged) { [IO.File]::Delete($path) }
        foreach ($path in $folders) { [IO.Directory]::Delete($path) }
        [IO.Directory]::Delete($plan.scratch)
        [IO.Directory]::Delete($plan.root)
    }
}

function Read-OdfReadReport($Spec, $Context, $Native, [string]$SocketDirectory, [string]$Directory) {
    $plan = Get-OdfReadPlan $Context $Directory
    Require (!(Test-Path -LiteralPath $plan.root)) 'ODF read process scratch survived.'
    $report = Read-As4OdfReport $Spec $Context.group $Native $SocketDirectory
    $report.schema = 'odf-read-derived-report-v1'
    $report
}
