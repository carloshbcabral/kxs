# Native Kotlin formatting

The development formatter is ktfmt 0.65, Kotlin style. The Windows x86_64 native
executable avoids the JDK 27 runtime warnings observed with the equivalent JVM
launcher. Other host profiles require qualification before use.

Prepare the checksum-pinned executable with PowerShell 7:

```powershell
./tooling/formatter/Prepare.ps1 -Archive <local-release-zip>
# Or explicitly permit the official release download:
./tooling/formatter/Prepare.ps1 -AllowNetwork
./gradlew.bat formatCheck --offline --no-daemon --max-workers=1
```

`formatApply` uses the same pinned executable. Build scripts and Kotlin sources
are included; generated files and identified third-party source overrides have
separate ownership. Both native exit failures and runtime warnings are blocking.
An existing external cache can be reused with `-PktfmtExecutable=<absolute-path>`;
the executable checksum remains mandatory. No binary is committed.
