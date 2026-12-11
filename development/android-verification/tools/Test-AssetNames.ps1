param([Parameter(Mandatory)][string]$PreparedInputs)
. "$PSScriptRoot/Common.ps1"
$prepared = Get-Content -LiteralPath $PreparedInputs -Raw | ConvertFrom-Json -AsHashtable
$isEnveloping = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Enveloping'
$isDetached = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'Detached'
$isMultiReference = $prepared.ContainsKey('profile') -and $prepared.profile -ceq 'MultiReference'
$sourceName = if ($isMultiReference) { 'multireferenceandroid/AndroidMultiReferenceAssets.kt' } elseif ($isDetached) { 'detachedandroid/AndroidDetachedAssets.kt' } elseif ($isEnveloping) { 'envelopingandroid/AndroidEnvelopingAssets.kt' } else { 'ecengineandroid/AndroidAssets.kt' }
$source = Get-Content "$PSScriptRoot/../src/main/kotlin/kotlinxmlsigner/$sourceName" -Raw
$match = [regex]::Match($source, '(?s)private const val ASSET_NAME_PATTERN: String\s*=\s*"([^"]+)"')
if (!$match.Success) { throw 'Could not read the actual Android asset-name allowlist.' }
$pattern = '\A' + $match.Groups[1].Value + '\z'
$positive = @($prepared.assets.asset)
$expected = if ($isMultiReference) { 32 } elseif ($isDetached) { 23 } elseif ($isEnveloping) { 18 } else { 75 }
if ($positive.Count -ne $expected -or @($positive | Select-Object -Unique).Count -ne $expected) { throw 'Exact unique bound asset names differ.' }
foreach ($name in $positive) { if ($name -cnotmatch $pattern) { throw "Actual bound asset rejected: $name" } }
$negative = @('../engine-matrix.json','/engine-matrix.json','engine-matrix.json/','engine-matrixXjson','ENGINE-matrix.json','runtime-binding.json','interop/../signature.der','interop/IR001/../signature.der','interop/IR001/signature.der/','interop/IR001/signature.der.bak','interop/IR001/signatureXder','interop/IR001/Signature.der','interop/IR01/signature.der','interop/IR0001/signature.der','interop/IRabc/signature.der','interop\\IR001\\signature.der','interop/IR001//signature.der','interop//IR001/signature.der','interop/IR001/receipt.json','interop/IR001/private-key.pk8','codec-matrix.json.bak','codec/matrix.json','android-matrix.json?x','interop/IR001/public-keyXx509','interop/IR001/signedinfoXc14n')
foreach ($name in $negative) { if ($name -cmatch $pattern) { throw "Pathname negative accepted: $name" } }
if ($isEnveloping) {
    $newNegative = @('../enveloping/a.xml','enveloping/../a.xml','enveloping/aXxml','enveloping/A.xml','paired/../EC_256_01.public.x509','paired/EC_256_01.private.pk8','paired/EC_256_01.SYNTHETIC.privateXpk8','paired/EC_256_01.SYNTHETIC.private.pk8.bak','paired/EC_256_01//public.x509','paired/SYNTHETIC-KEYS.tsv.bak')
    foreach ($name in $newNegative) {
        if ($name -cmatch $pattern) { throw "Enveloping pathname negative accepted: $name" }
    }
    $negative += $newNegative
}
if ($isDetached) {
    $newNegative = @('../detached/all256.bin','detached/../all256.bin','detached/all256Xbin','detached/ALL256.bin','detached/empty.bin/','detached/empty.bin.bak','detached/host-observations.tsv.bak','detached//matrix.json','detached\\matrix.json','paired/EC_256_01.private.pk8','paired/TEST-ONLY.txt')
    foreach ($name in $newNegative) { if ($name -cmatch $pattern) { throw "Detached pathname negative accepted: $name" } }
    $negative += $newNegative
}
@{ scope = 'IO_ONLY_NO_DEVICE_CREDIT'; boundNamesAccepted = $positive.Count; pathnameNegativesRejected = $negative.Count; passed = $true } | ConvertTo-Json
