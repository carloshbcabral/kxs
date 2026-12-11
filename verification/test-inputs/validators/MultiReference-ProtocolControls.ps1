function Get-MultiReferenceProtocolControlResults([string]$OutputRoot,[string]$ControlRoot,[string]$PairedFixtureAssessment,[bool]$Persist) {
    $specs=@($verificationRegistry.groups|Where-Object group -CEQ 'multireference88');Require ($specs.Count -eq 1) 'Multi-reference control group differs.'
    $spec=$specs[0];$results=[Collections.Generic.List[object]]::new()
    $names=@('POSITIVE','WIRE_MISSING','WIRE_DUPLICATE','WIRE_ORDER','WIRE_OPERATIONS','WIRE_CONSTRUCTORS','WIRE_PRIVATE_WITNESS','WIRE_PUBLIC_ZERO','WIRE_PLATFORM_NEX','INDEX_ALL_PASSED','INDEX_COMPLETED','INDEX_MATRIX','INDEX_BINDING','NATIVE_EXIT','NATIVE_WARNING','NATIVE_MARKER','CAPTURE_MISSING','CAPTURE_EXTRA','CAPTURE_URI_ORDER','CAPTURE_PUBLIC_KEY','CAPTURE_TARGETS','CAPTURE_ALGORITHM','KEY_USAGE','PUBLIC_DECLARATION')
    function Check-MultiReferenceControl([string]$Engine,[string]$Id,[bool]$Accept,[string]$Prefix,[scriptblock]$Action) {
        $reason=$null;try{$null=& $Action}catch{$reason=$_.Exception.Message}
        Require (($Accept -and $null -eq $reason) -or (!$Accept -and $null -ne $reason -and $reason.StartsWith($Prefix,[StringComparison]::Ordinal))) ('Multi-reference protocol control differed: '+$Id+' / '+$reason)
        $results.Add([ordered]@{engine=$Engine;id=$Id;passed=$true;rejected=(!$Accept);reason=$reason;scope='IO_ONLY_NO_NATIVE_PRODUCT_OR_COVERAGE_CREDIT'})
    }
    function Control-MultiReferenceBytes([string]$Path,[byte[]]$Bytes) {
        if($Persist){Require (!(Test-Path -LiteralPath $Path)) 'Preserve multi-reference control bytes.';[void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path));[IO.File]::WriteAllBytes($Path,$Bytes)}
        Require ((Test-Path -LiteralPath $Path -PathType Leaf) -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) -ceq [Convert]::ToBase64String($Bytes)) 'Multi-reference retained mutant bytes differ from exact reapplication.'
    }
    foreach($engine in @('INTELLIJ','JACOCO')){
        $reportPath=Join-Path $OutputRoot "reports/$engine/multireference88.json"
        $reportJson=Read-MultiReferenceText $reportPath;$original=$reportJson|ConvertFrom-Json
        Validate-MultiReferenceReport $spec $original
        $sourceRecords=@((Get-MultiReferenceRecord $reportPath),$original.process)+@($original.files)
        $sourceBytes=[Collections.Generic.Dictionary[string,byte[]]]::new([StringComparer]::Ordinal)
        foreach($file in $original.files){$relative=[IO.Path]::GetRelativePath($original.wireDirectory,$file.path).Replace([char]92,[char]47);$sourceBytes.Add($relative,[IO.File]::ReadAllBytes($file.path))}
        foreach($name in $names){
            $directory=Join-Path $ControlRoot "$engine/$name"
            $value=$reportJson|ConvertFrom-Json
            if($name -ceq 'POSITIVE'){
                Check-MultiReferenceControl $engine $name $true '' {Validate-MultiReferenceReport $spec $value};continue
            }
            if($name.StartsWith('INDEX_',[StringComparison]::Ordinal)){
                switch($name){
                    INDEX_ALL_PASSED {$value.allPassed=$true}
                    INDEX_COMPLETED {$value.completed=$false}
                    INDEX_MATRIX {$value.matrix='changed'}
                    INDEX_BINDING {$value.files[0].sha256='0'*64}
                }
                $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $value -Depth 40 -Compress)+"`n")
                $path=Join-Path $directory 'mutant-index.json';Control-MultiReferenceBytes $path $bytes
                Check-MultiReferenceControl $engine $name $false 'Multi-reference derived index differs' {Validate-MultiReferenceReport $spec (Json $path)};continue
            }
            if($name.StartsWith('NATIVE_',[StringComparison]::Ordinal)){
                $native=Json $original.process.path
                switch($name){NATIVE_EXIT {$native.nativeExit=1};NATIVE_WARNING {$native.warnings=@('warning: synthetic IO mutation')};NATIVE_MARKER {$native.stdout='changed'}}
                $path=Join-Path $directory 'mutant-native.json';Control-MultiReferenceBytes $path ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $native -Depth 20 -Compress)+"`n"))
                $reason=if($name -ceq 'NATIVE_MARKER'){'Multi-reference native completion marker differs.'}else{'Multi-reference native outcome differs.'}
                Check-MultiReferenceControl $engine $name $false $reason {Assert-MultiReferenceNative (Json $path)};continue
            }
            $files=[Collections.Generic.Dictionary[string,byte[]]]::new($sourceBytes,[StringComparer]::Ordinal)
            $wire=[Text.Encoding]::UTF8.GetString($files['observations.tsv']).Replace("`r`n","`n")
            switch($name){
                WIRE_MISSING {$wire=($wire.Substring($wire.IndexOf([char]10)+1));$reason='MULTIREFERENCE_ROW_COUNT'}
                WIRE_DUPLICATE {$wire=$wire.Substring(0,$wire.IndexOf([char]10)+1)+$wire;$reason='MULTIREFERENCE_ROW_COUNT'}
                WIRE_ORDER {$lines=$wire.TrimEnd([char]10).Split([char]10);$lines[0],$lines[1]=$lines[1],$lines[0];$wire=($lines -join "`n")+"`n";$reason='MULTIREFERENCE_ROW_ID_STATE'}
                WIRE_OPERATIONS {$wire=$wire.Replace("A01`tPASS`t1`t2`t0`t3`t","A01`tPASS`t1`t2`t0`t2`t");$reason='MULTIREFERENCE_ROW_ACCOUNTING'}
                WIRE_CONSTRUCTORS {$wire=$wire.Replace("D01`tPASS`t0`t0`t1`t0`t","D01`tPASS`t0`t0`t0`t0`t");$reason='MULTIREFERENCE_ROW_ACCOUNTING'}
                WIRE_PRIVATE_WITNESS {$wire=$wire.Replace('PRIVATE_METADATA_WORKER=true|','');$reason='MULTIREFERENCE_PRIVATE_WITNESSES'}
                WIRE_PUBLIC_ZERO {$wire=[regex]::Replace($wire,'PUBLIC_READS=[1-9][0-9]*\|','PUBLIC_READS=0|');$reason='MULTIREFERENCE_PUBLIC_WITNESSES'}
                WIRE_PLATFORM_NEX {$wire=$wire.Replace("K01`tNOT_EXECUTED_PLATFORM_CAPABILITY`t","K01`tPASS`t");$reason='MULTIREFERENCE_ROW_ID_STATE'}
                CAPTURE_MISSING {$null=$files.Remove('portable/A01/document.xml');$reason='MULTIREFERENCE_OUTPUT_MEMBERSHIP'}
                CAPTURE_EXTRA {$files.Add('unexpected.txt',[Text.Encoding]::UTF8.GetBytes('unexpected'));$reason='MULTIREFERENCE_OUTPUT_MEMBERSHIP'}
                CAPTURE_URI_ORDER {$xml=[Text.Encoding]::UTF8.GetString($files['portable/A01/document.xml']);$files['portable/A01/document.xml']=[Text.Encoding]::UTF8.GetBytes($xml.Replace('URI="#A"','URI="#C"'));$reason='MULTIREFERENCE_CAPTURE_REFERENCE_ORDER'}
                CAPTURE_PUBLIC_KEY {$files['portable/A01/public-key.x509']=[byte[]]@(0,1,2);$reason='MULTIREFERENCE_CAPTURE_KEY'}
                CAPTURE_TARGETS {$text=[Text.Encoding]::UTF8.GetString($files['portable/A01/targets.tsv']);$files['portable/A01/targets.tsv']=[Text.Encoding]::UTF8.GetBytes($text.Replace('#A','#C'));$reason='MULTIREFERENCE_CAPTURE_TARGETS'}
                CAPTURE_ALGORITHM {$xml=[Text.Encoding]::UTF8.GetString($files['portable/A01/document.xml']);$files['portable/A01/document.xml']=[Text.Encoding]::UTF8.GetBytes($xml.Replace('rsa-sha256','rsa-sha512'));$reason='MULTIREFERENCE_CAPTURE_ALGORITHM'}
                KEY_USAGE {$text=[Text.Encoding]::UTF8.GetString($files['paired-key-usage.tsv']);$files['paired-key-usage.tsv']=[Text.Encoding]::UTF8.GetBytes($text.Replace($original.fixtureManifest.sha256,('0'*64)));$reason='MULTIREFERENCE_KEY_USAGE'}
                PUBLIC_DECLARATION {$files['public-fixture-declaration.tsv']=[Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($files['public-fixture-declaration.tsv'])+' ');$reason='MULTIREFERENCE_PUBLIC_DECLARATION'}
                default {throw 'Unknown predeclared multi-reference protocol mutation.'}
            }
            if($name.StartsWith('WIRE_',[StringComparison]::Ordinal)){
                Require ($wire -cne [Text.Encoding]::UTF8.GetString($sourceBytes['observations.tsv']).Replace("`r`n","`n")) 'Multi-reference wire mutation was a no-op.'
                $files['observations.tsv']=[Text.Encoding]::UTF8.GetBytes($wire)
            }
            foreach($relative in $files.Keys){Control-MultiReferenceBytes (Join-Path $directory $relative) $files[$relative]}
            $actual=@(Get-ChildItem -LiteralPath $directory -Recurse -File|ForEach-Object{[IO.Path]::GetRelativePath($directory,$_.FullName).Replace([char]92,[char]47)})
            SameIds $actual @($files.Keys) $false
            Check-MultiReferenceControl $engine $name $false $reason {Read-MultiReferenceWire $spec $directory $PairedFixtureAssessment}
        }
        foreach($record in $sourceRecords){Assert-MultiReferenceRecord $record}
    }
    $left=Json (Join-Path $OutputRoot 'reports/INTELLIJ/multireference88.json');$rightJson=Read-MultiReferenceText (Join-Path $OutputRoot 'reports/JACOCO/multireference88.json')
    Check-MultiReferenceControl 'PAIRED_ENGINES' 'PARITY_POSITIVE' $true '' {Compare-MultiReferenceCaptureValues $left ($rightJson|ConvertFrom-Json)}
    $right=$rightJson|ConvertFrom-Json;$right.captures[0].semanticXmlSha256='0'*64
    $parityPath=Join-Path $ControlRoot 'PAIRED_ENGINES/SEMANTIC_XML_CHANGED.json'
    Control-MultiReferenceBytes $parityPath ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $right -Depth 40 -Compress)+"`n"))
    Check-MultiReferenceControl 'PAIRED_ENGINES' 'PARITY_SEMANTIC_XML_CHANGED' $false 'Multi-reference paired recipe/key/ordered-target/semantic output differs.' {Compare-MultiReferenceCaptureValues $left (Json $parityPath)}
    Require ($results.Count -eq 50) 'Exact50 multi-reference protocol controls required.'
    return $results.ToArray()
}
function Assert-MultiReferenceProtocolControls([string]$OutputRoot,[string]$RunTag='initial') {
    Require ($RunTag -cmatch '^[a-z0-9-]+$') 'Invalid multi-reference protocol tag.'
    $record=Get-MultiReferenceRecord (Join-Path $OutputRoot "multireference-protocol-controls-result-$RunTag.json")
    $value=Json $record.path
    Require ($value.schema -ceq 'dev13-multireference-protocol-controls-v1' -and $value.completed -eq $true -and $value.allPassed -eq $true -and $value.count -eq 50 -and $value.cases.Count -eq 50 -and $value.nativeExecuted -eq $false -and $value.productCaseCredit -eq 0 -and $value.coverageClaims -eq 0 -and $value.privateKeyFilesCopied -eq 0 -and $value.sourceOfWireCopies -ceq 'ACTUAL_CURRENT_NATIVE_COLLECTOR_OUTPUTS') 'Multi-reference protocol scope differs.'
    $actual=@(Get-MultiReferenceProtocolControlResults $OutputRoot (Join-Path $OutputRoot "multireference-protocol-controls-$RunTag") $collectionInputs.pairedFixture.assessment.path $false)
    Require ((ConvertTo-MultiReferenceStableJson @($value.cases)) -ceq (ConvertTo-MultiReferenceStableJson @($actual))) 'Multi-reference readonly protocol reapplication differs.'
    return @{count=50;passed=$true;result=$record;nativeExecuted=$false;wireMutationsReappliedReadOnly=$true}
}
