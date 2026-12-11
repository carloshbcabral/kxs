Set-StrictMode -Version Latest

function Get-EnabledToolWarnings {
    param([string]$Text)
    # Cover JVM, Kotlin compiler, bracketed logger and ordinary runtime logger families.
    $pattern='(?i)^\s*(?:\d{4}-\d{2}-\d{2}[T ][0-9:.,+Z-]+\s+)?(?:\[(?!WARN(?:ING)?\])[^\]]+\]\s*)*(?:WARNING\s*:|w\s*:|\[WARN(?:ING)?\](?:\s|:|$)|WARN(?:ING)?(?:\s*[:|]|\s+)|(?:OpenJDK|Java HotSpot)[^\r\n]*\bwarning\s*:|Kotlin does not yet support \d+ JDK target, falling back|(?:Specifying |The ).+has been deprecated\.|Deprecated Gradle features were used in this build|Dependency lock state for .+ contains changing modules:|The Daemon will expire after the build after running out of JVM Metaspace\.|e:\s+warnings found and -Werror specified|e:\s+file:[^\r\n]+\x27lateinit\x27 is unnecessary:|e:\s+file:[^\r\n]+Redundant call of conversion method\.)'
    foreach($line in ($Text -split '\r?\n')){
        if($line -match $pattern){Write-Output $line}
    }
}

