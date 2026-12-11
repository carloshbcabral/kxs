Set-StrictMode -Version Latest
function Ar-PublicRuntime([string]$ProjectRoot,[string]$Path,[string]$Pin){
    $record=Ar-Record $Path;Ar-Assert ($record.sha256 -ceq $Pin) 'APPEND_PUBLIC_RUNTIME_PIN'
    $module=Join-Path ([IO.Path]::GetFullPath($ProjectRoot)) 'development/interop-verification'
    $common=Ar-Record (Join-Path $module 'tools/Common.ps1')
    $checked=& {param($CommonPath,$RuntimePath);. $CommonPath;$package=Assert-Package;$runtime=Assert-Runtime $RuntimePath;@{runtime=$runtime;package=$package}} $common.path $record.path
    $runtime=$checked.runtime.value
    Ar-Assert ($runtime.sources.Count -eq 17 -and $runtime.resources.Count -eq 57 -and $runtime.dependencies.Count -eq 2 -and $runtime.productDependency -is [bool] -and !$runtime.productDependency -and $runtime.friendFlags.Count -eq 0) 'APPEND_PUBLIC_RUNTIME_17_57_2'
    $null=Ar-Bound $checked.package
    Ar-Assert ($runtime.sourcePackage.sha256 -ceq $checked.package.sha256 -and $runtime.originalSourcePackage.sha256 -ceq $checked.package.sha256) 'APPEND_PUBLIC_CURRENT_SOURCE_PACKAGE'
    foreach($row in @($runtime.java,$runtime.sourcePackage,$runtime.originalSourcePackage,$runtime.buildHelper)){$null=Ar-Bound $row}
    $compiler=$null;$compilerRecord=$null
    foreach($name in @('compile','primary','format')){
        $null=Ar-Bound $runtime.quality[$name];$gate=Ar-Json $runtime.quality[$name].path
        Ar-Assert ($gate.schema -ceq 'kxs-independent-interop-quality-v1' -and $gate.gate -ceq $name -and $gate.passed -is [bool] -and $gate.passed -and $gate.nativeExit -eq 0 -and $gate.enabledWarnings.Count -eq 0 -and $gate.findings -eq 0 -and $gate.productDependency -is [bool] -and !$gate.productDependency -and $gate.friendFlags.Count -eq 0 -and $gate.sourceFingerprint -ceq $runtime.sourceFingerprint -and $gate.classesFingerprint -ceq $runtime.classesFingerprint) 'APPEND_PUBLIC_CURRENT_QUALITY'
        foreach($evidence in $gate.evidence){$null=Ar-Bound $evidence 268435456 $true}
        $native=Ar-Json $gate.evidence[0].path
        Ar-Assert ($native.passed -is [bool] -and $native.passed -and $native.exited -is [bool] -and $native.exited -and $native.timedOut -is [bool] -and !$native.timedOut -and $native.nativeExit -eq 0 -and $native.warnings.Count -eq 0) 'APPEND_PUBLIC_QUALITY_NATIVE'
        $null=Ar-Bound $gate.compilerInputs
        if($null -eq $compiler){$compilerRecord=$gate.compilerInputs;$compiler=Ar-Json $compilerRecord.path}else{Ar-Assert ($compilerRecord.sha256 -ceq $gate.compilerInputs.sha256 -and (Ar-SamePath $compilerRecord.path $gate.compilerInputs.path)) 'APPEND_PUBLIC_COMPILER_EXPORT_IDENTITY'}
    }
    Ar-Assert ($compiler.schema -ceq 'kxs-independent-interop-compiler-inputs-v1' -and $compiler.sources.Count -eq 17 -and $compiler.resources.Count -eq 57 -and $compiler.dependencies.Count -eq 2 -and $compiler.warningsAsErrors -is [bool] -and $compiler.warningsAsErrors -and $compiler.explicitApiStrict -is [bool] -and $compiler.explicitApiStrict -and $compiler.productDependency -is [bool] -and !$compiler.productDependency -and $compiler.friendFlags.Count -eq 0 -and $compiler.jvmTarget -ceq '17' -and $compiler.languageVersion -ceq '2.4' -and $compiler.apiVersion -ceq '2.4' -and (Ar-SamePath $compiler.classesDirectory $runtime.classesDirectory)) 'APPEND_PUBLIC_COMPILER_CLOSURE'
    foreach($pair in @(@('sources',$module),@('resources',$runtime.classesDirectory))){
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach($row in $compiler[$pair[0]]){$null=Ar-Bound $row;Ar-Assert ($seen.Add($row.relativePath) -and (Ar-SamePath $row.path (Join-Path $pair[1] $row.relativePath))) 'APPEND_PUBLIC_COMPILER_OWNER';$match=@($runtime[$pair[0]]|Where-Object path -CEQ $row.relativePath);Ar-Assert ($match.Count -eq 1 -and $match[0].sha256 -ceq $row.sha256 -and $match[0].bytes -eq $row.bytes) 'APPEND_PUBLIC_COMPILER_BYTES'}
    }
    foreach($row in $compiler.dependencies){$null=Ar-Bound $row;$match=@($runtime.dependencies|Where-Object coordinate -CEQ $row.coordinate);Ar-Assert ($match.Count -eq 1 -and $match[0].sha256 -ceq $row.sha256 -and $match[0].bytes -eq $row.bytes -and (Ar-SamePath $match[0].path $row.path)) 'APPEND_PUBLIC_DEPENDENCIES'}
    return @{record=$record;value=$runtime;compiler=$compiler;compilerRecord=$compilerRecord;moduleRoot=$module;package=$checked.package;common=$common}
}
function Ar-PublicPackage {
    $path=Join-Path $PSScriptRoot 'package-files.json';$record=Ar-Record $path;$value=Ar-Json $path
    Ar-Assert ($value.schema -ceq 'kxs-independent-append-reader-package-v1') 'APPEND_PUBLIC_PACKAGE_SCHEMA'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($row in $value.files){Ar-Assert ($row.path -cmatch '^[A-Za-z-]+[.](ps1|json|md)$' -and $seen.Add($row.path)) 'APPEND_PUBLIC_PACKAGE_OWNER';$null=Ar-Bound @{path=(Join-Path $PSScriptRoot $row.path);bytes=$row.bytes;sha256=$row.sha256}}
    $actual=@(Get-ChildItem -LiteralPath $PSScriptRoot -File|Where-Object Name -CNE 'package-files.json')
    Ar-Assert ($actual.Count -eq $seen.Count -and @($actual|Where-Object {!$seen.Contains($_.Name)}).Count -eq 0) 'APPEND_PUBLIC_PACKAGE_MEMBERSHIP'
    return $record
}
