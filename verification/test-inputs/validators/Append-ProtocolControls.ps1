function Get-AppendProtocolMatrix {
    @('POSITIVE','WIRE_MISSING','WIRE_DUPLICATE','WIRE_ORDER','WIRE_OPERATIONS','WIRE_CONSTRUCTORS','WIRE_PRIVATE_WITNESS','WIRE_PUBLIC_ZERO','WIRE_PLATFORM_NEX','INDEX_ALL_PASSED','INDEX_COMPLETED','INDEX_MATRIX','INDEX_BINDING','NATIVE_EXIT','NATIVE_WARNING','NATIVE_MARKER','CAPTURE_MISSING','CAPTURE_EXTRA','CAPTURE_URI_ORDER','CAPTURE_PUBLIC_KEY','CAPTURE_DECLARATION','CAPTURE_ALGORITHM','CAPTURE_OLD_SIGNED_INFO','CAPTURE_OLD_SIGNATURE_VALUE','KEY_USAGE','PUBLIC_DECLARATION')
}
function Invoke-AppendProtocolCaseSet($Spec,$Original,[string]$Label,[string]$ControlRoot,[string]$FixtureAssessment,[bool]$Persist) {
    Validate-AppendReport $Spec $Original
    $results=[Collections.Generic.List[object]]::new()
    $json=ConvertTo-Json -InputObject $Original -Depth 45
    $files=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
    foreach($file in $Original.files){Ah-Check $file;$relative=Ah-Relative $Original.wireDirectory $file.path;$files.Add($relative,[IO.File]::ReadAllBytes($file.path))}
    function Retain-AppendControl([string]$Path,[byte[]]$Bytes){
        if($Persist){Require (!(Test-Path -LiteralPath $Path)) 'Preserve append protocol controls.';[void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path));[IO.File]::WriteAllBytes($Path,$Bytes)}
        Require ((Test-Path -LiteralPath $Path -PathType Leaf) -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) -ceq [Convert]::ToBase64String($Bytes)) 'Append retained mutant bytes differ.'
    }
    function Check-AppendProtocol([string]$Name,[bool]$Accept,[string]$Prefix,[scriptblock]$Action){
        $reason=$null;try{$null=& $Action}catch{$reason=$_.Exception.Message}
        Require (($Accept -and $null -eq $reason) -or (!$Accept -and $null -ne $reason -and $reason.StartsWith($Prefix,[StringComparison]::Ordinal))) ('Append protocol control differed: '+$Name+' / '+$reason)
        $results.Add([ordered]@{source=$Label;id=$Name;passed=$true;rejected=(!$Accept);reason=$reason;scope='IO_ONLY_NO_NATIVE_PRODUCT_OR_COVERAGE_CREDIT'})
    }
    foreach($name in Get-AppendProtocolMatrix){
        $directory=Join-Path $ControlRoot "$Label/$name";$value=$json|ConvertFrom-Json
        if($name -ceq 'POSITIVE'){Check-AppendProtocol $name $true '' {Validate-AppendReport $Spec $value};continue}
        if($name.StartsWith('INDEX_',[StringComparison]::Ordinal)){
            switch($name){INDEX_ALL_PASSED {$value.allPassed=$true};INDEX_COMPLETED {$value.completed=$false};INDEX_MATRIX {$value.matrix='changed'};INDEX_BINDING {$value.files[0].sha256='0'*64}}
            $path=Join-Path $directory 'mutant-index.json';Retain-AppendControl $path ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $value -Depth 45)+"`n"))
            Check-AppendProtocol $name $false 'Append derived index differs' {Validate-AppendReport $Spec (Json $path)};continue
        }
        if($name.StartsWith('NATIVE_',[StringComparison]::Ordinal)){
            $native=Json $Original.process.path
            switch($name){NATIVE_EXIT {$native.nativeExit=1};NATIVE_WARNING {$native.warnings=@('warning: synthetic IO mutation')};NATIVE_MARKER {$native.stdout='changed'}}
            $path=Join-Path $directory 'mutant-native.json';Retain-AppendControl $path ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $native -Depth 25)+"`n"))
            $reason=if($name -ceq 'NATIVE_MARKER'){'Append native completion marker differs.'}else{'AH_NATIVE_OUTCOME'}
            Check-AppendProtocol $name $false $reason {Assert-AppendNative (Json $path)};continue
        }
        $changed=[Collections.Generic.Dictionary[string,byte[]]]::new($files,[StringComparer]::Ordinal)
        $wire=[Text.Encoding]::UTF8.GetString($files['observations.tsv']).Replace("`r`n","`n")
        switch($name){
            WIRE_MISSING {$wire=$wire.Substring($wire.IndexOf([char]10)+1);$reason='AH_ROW_COUNT'}
            WIRE_DUPLICATE {$wire=$wire.Substring(0,$wire.IndexOf([char]10)+1)+$wire;$reason='AH_ROW_COUNT'}
            WIRE_ORDER {$lines=$wire.TrimEnd([char]10).Split([char]10);$lines[0],$lines[1]=$lines[1],$lines[0];$wire=($lines -join "`n")+"`n";$reason='AH_ROW_ID_STATUS'}
            WIRE_OPERATIONS {$lines=$wire.TrimEnd([char]10).Split([char]10);$f=$lines[0].Split([char]9);$f[5]='99';$lines[0]=$f -join "`t";$wire=($lines -join "`n")+"`n";$reason='AH_ROW_ACCOUNTING'}
            WIRE_CONSTRUCTORS {$lines=$wire.TrimEnd([char]10).Split([char]10);$f=$lines[0].Split([char]9);$f[4]='1';$lines[0]=$f -join "`t";$wire=($lines -join "`n")+"`n";$reason='AH_ROW_ACCOUNTING'}
            WIRE_PRIVATE_WITNESS {$wire=$wire.Replace('PRIVATE_METADATA_WORKER=true|','');$reason='AH_ROW_DETAILS_Q05'}
            WIRE_PUBLIC_ZERO {$wire=[regex]::Replace($wire,'PUBLIC_READS=[1-9][0-9]*\|','PUBLIC_READS=0|');$reason='AH_MAIN_WITNESSES'}
            WIRE_PLATFORM_NEX {$wire=$wire.Replace("K01`tNOT_EXECUTED_PLATFORM_CAPABILITY`t","K01`tPASS`t");$reason='AH_ROW_ID_STATUS'}
            CAPTURE_MISSING {$null=$changed.Remove('portable/P01/document.xml');$reason='AH_CLOSED_MEMBERSHIP'}
            CAPTURE_EXTRA {$changed.Add('unexpected.txt',[Text.Encoding]::UTF8.GetBytes('unexpected'));$reason='AH_CLOSED_MEMBERSHIP'}
            CAPTURE_PUBLIC_KEY {$changed['portable/P01/new-public-key.x509']=[byte[]]@(0,1,2);$reason='AH_CAPTURE_KEYS'}
            CAPTURE_DECLARATION {$text=[Text.Encoding]::UTF8.GetString($changed['portable/P01/signatures.tsv']);$changed['portable/P01/signatures.tsv']=[Text.Encoding]::UTF8.GetBytes($text.Replace('#A','#C'));$reason='AH_CAPTURE_DECLARATION'}
            CAPTURE_URI_ORDER {$text=[Text.Encoding]::UTF8.GetString($changed['portable/P01/document.xml']);$offset=$text.LastIndexOf('URI="#A"',[StringComparison]::Ordinal);Require ($offset -ge 0) 'Append mutation anchor missing.';$text=$text.Remove($offset,8).Insert($offset,'URI="#C"');$changed['portable/P01/document.xml']=[Text.Encoding]::UTF8.GetBytes($text);$reason='AH_CAPTURE_REFERENCE_PROFILE'}
            CAPTURE_ALGORITHM {$text=[Text.Encoding]::UTF8.GetString($changed['portable/P01/document.xml']);$offset=$text.LastIndexOf('rsa-sha256',[StringComparison]::Ordinal);Require ($offset -ge 0) 'Append mutation anchor missing.';$text=$text.Remove($offset,10).Insert($offset,'rsa-sha512');$changed['portable/P01/document.xml']=[Text.Encoding]::UTF8.GetBytes($text);$reason='AH_CAPTURE_METHOD'}
            CAPTURE_OLD_SIGNED_INFO {$text=[Text.Encoding]::UTF8.GetString($changed['portable/P01/document.xml']);$offset=$text.IndexOf('URI="#A"',[StringComparison]::Ordinal);Require ($offset -ge 0) 'Append mutation anchor missing.';$text=$text.Remove($offset,8).Insert($offset,'URI="#C"');$changed['portable/P01/document.xml']=[Text.Encoding]::UTF8.GetBytes($text);$reason='AH_OLD_SIGNATURE_PRESERVATION'}
            CAPTURE_OLD_SIGNATURE_VALUE {$text=[Text.Encoding]::UTF8.GetString($changed['portable/P01/document.xml']);$match=[regex]::Match($text,'<kxsds:SignatureValue>([^<]+)</kxsds:SignatureValue>');Require $match.Success 'Append mutation anchor missing.';$g=$match.Groups[1];$first=if($g.Value[0] -ceq 'A'){'B'}else{'A'};$text=$text.Remove($g.Index,1).Insert($g.Index,$first);$changed['portable/P01/document.xml']=[Text.Encoding]::UTF8.GetBytes($text);$reason='AH_OLD_SIGNATURE_PRESERVATION'}
            KEY_USAGE {$text=[Text.Encoding]::UTF8.GetString($changed['paired-key-usage.tsv']);$changed['paired-key-usage.tsv']=[Text.Encoding]::UTF8.GetBytes($text.Replace($Original.fixtureManifest.sha256,('0'*64)));$reason='AH_KEY_USAGE'}
            PUBLIC_DECLARATION {$changed['public-fixture-declaration.tsv']=[Text.Encoding]::UTF8.GetBytes('changed');$reason='AH_PUBLIC_DECLARATION'}
            default {throw 'Unknown append protocol mutation.'}
        }
        if($name.StartsWith('WIRE_',[StringComparison]::Ordinal)){Require ($wire -cne [Text.Encoding]::UTF8.GetString($files['observations.tsv']).Replace("`r`n","`n")) 'Append wire mutation was a no-op.';$changed['observations.tsv']=[Text.Encoding]::UTF8.GetBytes($wire)}
        foreach($relative in $changed.Keys){Retain-AppendControl (Join-Path $directory $relative) $changed[$relative]}
        $actual=@(Get-ChildItem -LiteralPath $directory -Recurse -File|ForEach-Object{Ah-Relative $directory $_.FullName});SameIds $actual @($changed.Keys) $false
        Check-AppendProtocol $name $false $reason {Read-AppendWire $Spec $directory $FixtureAssessment}
    }
    foreach($file in $Original.files){Ah-Check $file};Ah-Check $Original.process
    Require ($results.Count -eq 26) 'Exact26 append source protocol cases required.'
    $results.ToArray()
}
function Get-AppendProtocolControlResults([string]$OutputRoot,[string]$ControlRoot,[string]$FixtureAssessment,[bool]$Persist) {
    $spec=@($verificationRegistry.groups|Where-Object group -CEQ 'append42');Require ($spec.Count -eq 1) 'Append protocol group differs.'
    $rows=@(foreach($engine in @('INTELLIJ','JACOCO')){$value=Json (Join-Path $OutputRoot "reports/$engine/append42.json");Invoke-AppendProtocolCaseSet $spec[0] $value $engine $ControlRoot $FixtureAssessment $Persist})
    Require ($rows.Count -eq 52) 'Exact52 engine-scoped append controls required.'
    $left=Json (Join-Path $OutputRoot 'reports/INTELLIJ/append42.json');$right=Json (Join-Path $OutputRoot 'reports/JACOCO/append42.json')
    $null=Compare-AppendCaptureValues $left $right
    $rows+=@([ordered]@{source='PAIRED_ENGINES';id='PARITY_POSITIVE';passed=$true;rejected=$false;reason=$null;scope='IO_ONLY_NO_NATIVE_PRODUCT_OR_COVERAGE_CREDIT'})
    $right.captures[0].semanticXmlSha256='0'*64;$reason=$null;try{$null=Compare-AppendCaptureValues $left $right}catch{$reason=$_.Exception.Message}
    Require ($reason -ceq 'Append paired recipe/key/preservation/semantic output differs.') 'Append paired negative control differs.'
    $rows+=@([ordered]@{source='PAIRED_ENGINES';id='PARITY_SEMANTIC_XML_CHANGED';passed=$true;rejected=$true;reason=$reason;scope='IO_ONLY_NO_NATIVE_PRODUCT_OR_COVERAGE_CREDIT'})
    $rows
}
function Assert-AppendProtocolControls([string]$OutputRoot,[string]$RunTag='initial') {
    Require ($RunTag -cmatch '^[a-z0-9-]+$') 'Invalid append protocol tag.'
    $record=Ah-Record (Join-Path $OutputRoot "append-protocol-controls-result-$RunTag.json");$value=Json $record.path
    Require ($value.schema -ceq 'append-protocol-controls-v1' -and $value.completed -is [bool] -and $value.completed -and $value.allPassed -is [bool] -and $value.allPassed -and $value.count -eq 54 -and $value.cases.Count -eq 54 -and $value.nativeExecuted -eq $false -and $value.productCaseCredit -eq 0 -and $value.coverageClaims -eq 0 -and $value.privateKeyFilesCopied -eq 0 -and $value.sourceOfWireCopies -ceq 'ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS') 'Append protocol control scope differs.'
    $actual=@(Get-AppendProtocolControlResults $OutputRoot (Join-Path $OutputRoot "append-protocol-controls-$RunTag") $collectionInputs.pairedFixture.assessment.path $false)
    Require ((ConvertTo-AppendStableJson @($value.cases)) -ceq (ConvertTo-AppendStableJson @($actual))) 'Append readonly protocol reapplication differs.'
    @{count=54;passed=$true;result=$record;nativeExecuted=$false;wireMutationsReappliedReadOnly=$true}
}
