# Stored process identity is the launch PID together with its UTC launch instant.
# No operating-system process is opened, started or terminated by this helper.
function Read-CollectionProcessIdentity {
    param($Launch,$Native,[int]$ExpectedExit,[Collections.Generic.HashSet[string]]$Seen)
    if ($null -eq $Launch.PSObject.Properties['pid'] -or $null -eq $Native.PSObject.Properties['pid'] -or $Launch.pid -le 0 -or $Launch.pid -ne $Native.pid) { throw 'COLLECTION_PROCESS_PID_MISMATCH' }
    if ($null -eq $Launch.PSObject.Properties['startedUtc'] -or $null -eq $Launch.startedUtc -or [string]::IsNullOrWhiteSpace([string]$Launch.startedUtc)) { throw 'COLLECTION_PROCESS_START_MISSING' }
    $value = $Launch.startedUtc
    if ($value -is [DateTimeOffset]) { $instant = $value.ToUniversalTime() }
    elseif ($value -is [DateTime]) { $instant = [DateTimeOffset]::new($value.ToUniversalTime()) }
    else {
        $parsed = [DateTimeOffset]::MinValue
        if (![DateTimeOffset]::TryParseExact([string]$value,'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$parsed)) { throw 'COLLECTION_PROCESS_START_INVALID' }
        $instant = $parsed.ToUniversalTime()
    }
    if ($Native.exited -isnot [bool] -or !$Native.exited -or $Native.timedOut -isnot [bool] -or $Native.timedOut -or $Native.nativeExit -ne $ExpectedExit -or $Native.warnings.Count -ne 0) { throw 'COLLECTION_PROCESS_EXIT_MISMATCH' }
    $key = [string]$Launch.pid + '@' + [string]$instant.UtcTicks
    if (!$Seen.Add($key)) { throw 'COLLECTION_PROCESS_IDENTITY_DUPLICATE' }
    [pscustomobject]@{ pid=[int]$Launch.pid; startedUtc=$instant.ToString('o'); startedUtcTicks=$instant.UtcTicks; key=$key }
}
function Test-CollectionProcessIdentity {
    $recipes = @(
        @{id='ID01_DUPLICATE_IDENTITY';expected='COLLECTION_PROCESS_IDENTITY_DUPLICATE';mode='DUPLICATE'},
        @{id='ID02_PID_MISMATCH';expected='COLLECTION_PROCESS_PID_MISMATCH';mode='MISMATCH'},
        @{id='ID03_START_MISSING';expected='COLLECTION_PROCESS_START_MISSING';mode='START_MISSING'},
        @{id='ID04_LEGITIMATE_PID_REUSE';expected=$null;mode='REUSE'},
        @{id='ID05_EXIT_REQUIRED';expected='COLLECTION_PROCESS_EXIT_MISMATCH';mode='EXIT'}
    )
    $rows = @(foreach ($recipe in $recipes) {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $launch = [pscustomobject]@{pid=1234;startedUtc='2000-01-01T00:00:00.0000000Z'}
        $native = [pscustomobject]@{pid=1234;nativeExit=0;exited=$true;timedOut=$false;warnings=@()}
        $diagnostic = $null
        try {
            switch ($recipe.mode) {
                DUPLICATE { $null=Read-CollectionProcessIdentity $launch $native 0 $seen; $null=Read-CollectionProcessIdentity $launch $native 0 $seen }
                MISMATCH { $native.pid=1235; $null=Read-CollectionProcessIdentity $launch $native 0 $seen }
                START_MISSING { $launch.PSObject.Properties.Remove('startedUtc'); $null=Read-CollectionProcessIdentity $launch $native 0 $seen }
                REUSE { $null=Read-CollectionProcessIdentity $launch $native 0 $seen; $launch.startedUtc='2000-01-01T00:01:00.0000000Z'; $null=Read-CollectionProcessIdentity $launch $native 0 $seen; if($seen.Count -ne 2){throw 'LEGITIMATE_REUSE_NOT_RETAINED'} }
                EXIT { $native.exited=$false; $null=Read-CollectionProcessIdentity $launch $native 0 $seen }
            }
        } catch { $diagnostic=$_.Exception.Message }
        if ($diagnostic -cne $recipe.expected) { throw ('Identity IO control failed: '+$recipe.id+': '+$diagnostic) }
        @{id=$recipe.id;passed=$true;diagnostic=$diagnostic;scope='SYNTHETIC_IO_ONLY_NO_PROCESS_OR_BEHAVIOR_CREDIT'}
    })
    @{passed=$true;count=$rows.Count;cases=$rows;nativeExecuted=$false}
}
