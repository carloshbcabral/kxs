#requires -Version 7.6

# The runner provides Require and Assert-FileRecord. A fixture descriptor comes from
# an admitted profile contract. DPS supplies its owned output directory. The fiscal
# adapter has already created its output directory and supplies the key path only.
function Start-OwnedPkcs12KeytoolProcess([Diagnostics.ProcessStartInfo]$StartInfo) {
    [Diagnostics.Process]::Start($StartInfo)
}

function Invoke-OwnedPkcs12Fixture($Fixture,[string[]]$Invocation,[string]$JavaDirectory,[scriptblock]$Run) {
    $root = Get-Item -LiteralPath $Fixture.root -Force
    Require ($root.PSIsContainer -and !$root.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) 'Expected a physical owned collector directory.'
    $keyPath = [IO.Path]::GetFullPath($Fixture.path)
    $keyRoot = [IO.Path]::GetDirectoryName($keyPath)
    $keyRootName = [IO.Path]::GetFileName($keyRoot)
    Require ([IO.Path]::IsPathFullyQualified($Fixture.path) -and
        [IO.Path]::GetDirectoryName($keyRoot) -ieq $root.FullName -and
        $keyRootName -cmatch '^ephemeral-(?:dps|esocial|reinf|fiscal)-key$' -and
        [IO.Path]::GetFileName($keyPath) -ceq 'fixture.p12') 'Expected an owned PKCS#12 fixture path.'
    $variable = $Fixture.passwordVariable
    Require ($variable -cmatch '^KXS_(?:(?:DPS|CTE|MDFE|BPE|NF3E|NFCOM)_CONFORMANCE|(?:ESOCIAL|REINF)_SYNTHETIC)_PASSWORD$' -and
        ($Fixture.aliases -join '|') -ceq 'signer|other' -and $Fixture.keyAlgorithm -ceq 'RSA' -and $Fixture.keyBits -eq 2048 -and
        $Fixture.signatureAlgorithm -ceq 'SHA256withRSA' -and $Fixture.validityDays -eq 365 -and $Fixture.storeType -ceq 'PKCS12' -and
        $Fixture.subjectPrefix -cmatch '^(?:DPS|ESOCIAL|REINF|cte-400|mdfe-300|bpe-100|nf3e-100|nfcom-100) synthetic$') 'Unexpected synthetic PKCS#12 fixture parameters.'
    $label = if ($Fixture.Contains('diagnosticLabel')) { $Fixture.diagnosticLabel } else { 'Fiscal standalone' }
    $output = $null
    if ($Fixture.Contains('outputDirectory')) {
        $output = [IO.Path]::GetFullPath($Fixture.outputDirectory)
        Require ([IO.Path]::IsPathFullyQualified($Fixture.outputDirectory) -and
            [IO.Path]::GetDirectoryName($output) -ieq $root.FullName -and
            [IO.Path]::GetFileName($output) -cmatch '^(?:dps|esocial|reinf)-output$') 'Expected an owned PKCS#12 collector output directory.'
    }
    Require (!(Test-Path -LiteralPath $keyRoot) -and ($null -eq $output -or !(Test-Path -LiteralPath $output)) -and
        $null -eq [Environment]::GetEnvironmentVariable($variable,'Process')) "$label owned output or credential context already exists."
    [void][IO.Directory]::CreateDirectory($keyRoot)
    try {
        if ($null -ne $output) { [void][IO.Directory]::CreateDirectory($output) }
        [Environment]::SetEnvironmentVariable($variable,
            [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)), 'Process')
        foreach ($alias in $Fixture.aliases) {
            Assert-FileRecord $Fixture.keytool
            $start = [Diagnostics.ProcessStartInfo]::new($Fixture.keytool.path)
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $null = $start.Environment.Remove('JDK_JAVA_OPTIONS')
            $null = $start.Environment.Remove('_JAVA_OPTIONS')
            $null = $start.Environment.Remove('JAVA_TOOL_OPTIONS')
            foreach ($value in @('-J-Xmx256m','-J-XX:ActiveProcessorCount=1','-genkeypair','-alias',$alias,
                '-dname',"CN=$($Fixture.subjectPrefix) $alias",'-keyalg',$Fixture.keyAlgorithm,'-keysize',[string]$Fixture.keyBits,
                '-sigalg',$Fixture.signatureAlgorithm,'-validity',[string]$Fixture.validityDays,'-storetype',$Fixture.storeType,
                '-keystore',$keyPath,'-storepass:env',$variable,'-noprompt')) {
                $start.ArgumentList.Add($value)
            }
            $proc = Start-OwnedPkcs12KeytoolProcess $start
            try {
                $stdout = $proc.StandardOutput.ReadToEndAsync()
                $stderr = $proc.StandardError.ReadToEndAsync()
                if (!$proc.WaitForExit(90000)) {
                    $proc.Kill()
                    Require ($proc.WaitForExit(30000)) "The owned $label key generator did not stop."
                    throw "Synthetic $label key generation timed out."
                }
                Require ($proc.ExitCode -eq 0 -and !$stdout.GetAwaiter().GetResult().Length -and
                    $stderr.GetAwaiter().GetResult() -notmatch '(?i)warning|deprecated') "Synthetic $label key generation failed."
            } finally { $proc.Dispose() }
        }
        & $Run $Invocation $JavaDirectory
    } finally {
        [Environment]::SetEnvironmentVariable($variable,[NullString]::Value,'Process')
        $owned = Get-Item -LiteralPath $keyRoot -Force
        Require (!$owned.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -and
            [IO.Path]::GetDirectoryName($owned.FullName) -ieq $root.FullName -and
            [IO.Path]::GetFileName($owned.FullName) -ceq $keyRootName) "$label cleanup ownership differs."
        if (Test-Path -LiteralPath $keyPath -PathType Leaf) { [IO.File]::Delete($keyPath) }
        $owned.Delete()
        Require (!(Test-Path -LiteralPath $keyRoot)) "$label ephemeral credentials survived."
    }
}
