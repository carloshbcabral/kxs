#requires -Version 7.6
param(
    [Parameter(Mandatory)][ValidateSet('Prepare','Build','ExportInputs','Audit','RuntimeControls','Qualify','Accept','Verify')][string]$Phase,
    [ValidatePattern('^attempt-[0-9]{3}$')][string]$Attempt='attempt-001',
    [string]$Inputs,
    [switch]$AllowNetwork
)
. (Join-Path $PSScriptRoot 'Common.ps1')
if($AllowNetwork -and $Phase -cnotin @('Prepare','Build','ExportInputs')){throw 'Only explicit preparation, construction and input-export phases may request network access.'}
$null=Assert-ToolPackage
switch($Phase){
    Prepare {& (Join-Path $PSScriptRoot 'Prepare.ps1') -AllowNetwork:$AllowNetwork}
    Build {& (Join-Path $PSScriptRoot 'Build.ps1') -Attempt $Attempt -AllowNetwork:$AllowNetwork}
    ExportInputs {
        $arguments=@('exportDetektAnalysisInputs','--no-daemon','--max-workers=1','--console=plain','--warning-mode=fail','--dependency-verification=strict','--no-scan')
        if(!$AllowNetwork){$arguments+='--offline'}
        Push-Location -LiteralPath $script:DetektProject
        try{& (Join-Path $script:DetektProject 'gradlew.bat') @arguments;$nativeExit=$LASTEXITCODE}finally{Pop-Location}
        if($nativeExit -ne 0){throw 'Current project input export failed.'}
    }
    Audit {& (Join-Path $PSScriptRoot 'Audit-Runtime.ps1') -Attempt $Attempt}
    RuntimeControls {& (Join-Path $PSScriptRoot 'Test-RuntimeContract.ps1') -Attempt $Attempt}
    Qualify {
        $arguments=@{Attempt=$Attempt}
        if(![string]::IsNullOrWhiteSpace($Inputs)){$arguments.Inputs=$Inputs}
        & (Join-Path $PSScriptRoot 'Requalify.ps1') @arguments
    }
    Accept {& (Join-Path $PSScriptRoot 'Accept-Qualification.ps1') -MatrixAttempt $Attempt -ResourceAttempt $Attempt}
    Verify {& (Join-Path $PSScriptRoot 'Verify.ps1')}
}
