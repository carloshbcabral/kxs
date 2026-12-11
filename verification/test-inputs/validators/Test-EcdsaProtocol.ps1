param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$OutputRoot,
    [ValidatePattern('^[a-z0-9-]+$')][string]$RunTag = 'initial'
)
. (Join-Path $PSScriptRoot 'Initialize.ps1') -ProjectRoot $ProjectRoot
Require (!(Test-Path -LiteralPath (Join-Path $OutputRoot "ecdsa-protocol-controls-result-$RunTag.json"))) 'Preserve previous protocol controls.'
$matrix=@(
    @{id='EC001';group='ecdsa-codec165';mutation='NONE';accept=$true},
    @{id='EC002';group='ecdsa-codec165';mutation='MISSING';accept=$false},
    @{id='EC003';group='ecdsa-codec165';mutation='DUPLICATE';accept=$false},
    @{id='EC004';group='ecdsa-codec165';mutation='CODEC147_NEX';accept=$false},
    @{id='EC005';group='ecdsa-codec165';mutation='PROVIDER_CHANGED';accept=$false},
    @{id='EC006';group='ecdsa-codec165';mutation='TRUST_PROMOTED';accept=$false},
    @{id='EC007';group='ecdsa-codec165';mutation='PRODUCT_QUALIFICATION_PROMOTED';accept=$false},
    @{id='EE001';group='ecdsa-engine167';mutation='NONE';accept=$true},
    @{id='EE002';group='ecdsa-engine167';mutation='MISSING';accept=$false},
    @{id='EE003';group='ecdsa-engine167';mutation='DUPLICATE';accept=$false},
    @{id='EE004';group='ecdsa-engine167';mutation='KEYSTORE_PROMOTED';accept=$false},
    @{id='EE005';group='ecdsa-engine167';mutation='PASS_DEMOTED';accept=$false},
    @{id='EE006';group='ecdsa-engine167';mutation='ALL_PASSED';accept=$false},
    @{id='EE007';group='ecdsa-engine167';mutation='COMPLETED';accept=$false},
    @{id='EE008';group='ecdsa-engine167';mutation='ANDROID_PROMOTED';accept=$false},
    @{id='EE009';group='ecdsa-engine167';mutation='TRUST_PROMOTED';accept=$false},
    @{id='EE010';group='ecdsa-engine167';mutation='REFERENCES_PROMOTED';accept=$false},
    @{id='EE011';group='ecdsa-engine167';mutation='WRONG_OBSERVATION';accept=$false},
    @{id='EE012';group='ecdsa-engine167';mutation='WRONG_MATRIX';accept=$false}
)
$results=@()
foreach($engine in @('INTELLIJ','JACOCO')){foreach($case in $matrix){
    $source=Join-Path $OutputRoot ('reports/'+$engine+'/'+$case.group+'.json')
    $value=Json $source
    switch($case.mutation){
        'NONE' {}
        'MISSING' {$value.cases=@($value.cases|Select-Object -SkipLast 1)}
        'DUPLICATE' {$value.cases[1].id=$value.cases[0].id}
        'CODEC147_NEX' {$value.cases[146].status='NEX'}
        'PROVIDER_CHANGED' {$value.providerIdentityAndOrderUnchanged=$false}
        'TRUST_PROMOTED' {$value.trust='VALID'}
        'PRODUCT_QUALIFICATION_PROMOTED' {$value.productJcaAdapterQualified=$true}
        'KEYSTORE_PROMOTED' {$value.cases[166].status='PASS'}
        'PASS_DEMOTED' {$value.cases[0].status='NEX'}
        'ALL_PASSED' {$value.allPassed=$true}
        'COMPLETED' {$value.completed=$true}
        'ANDROID_PROMOTED' {$value.android='PASS'}
        'REFERENCES_PROMOTED' {$value.independentInteropReferences='VALID'}
        'WRONG_OBSERVATION' {$value.cases[0].observation='SYNTHETIC_WRONG'}
        'WRONG_MATRIX' {$value.matrixSha256='0'*64}
    }
    $spec=@($verificationRegistry.groups|Where-Object group -CEQ $case.group)[0]
    $isAccepted=$true;$diagnostic=$null
    try{ValidateReport $spec $value 0 ''}catch{$isAccepted=$false;$diagnostic=$_.Exception.Message}
    Require ($isAccepted -eq $case.accept) ('Unexpected ECDSA transport classification: '+$case.id+'/'+$engine)
    $results+=@{engineLabel=$engine;id=$case.id;expectedAccepted=$case.accept;actualAccepted=$isAccepted;diagnostic=$diagnostic;sourceReportSha256=(Hash $source);cryptographicCaseCredit=0}
}}
Require ($results.Count -eq 38) 'Exact38 ECDSA protocol invocations required.'
Write-CollectionJson (Join-Path $OutputRoot "ecdsa-protocol-controls-result-$RunTag.json") @{schema='dev10-ecdsa-wire-protocol-controls-v1';completed=$true;allPassed=$true;count=38;positivePerLabel=2;negativePerLabel=17;cases=$results;nativeExecuted=$false;cryptographicCaseCredit=0;coverageClaims=0}
'ECDSA_TRANSPORT_19_CASES_PER_LABEL_38_IO_CONTROLS_PASS_NO_NATIVE_COVERAGE'
