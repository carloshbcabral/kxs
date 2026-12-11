# Exact semantic fingerprint used by the raw observer; no execution report is an oracle.
function Get-RawObservationFingerprint($Rows){
    $text=[Text.StringBuilder]::new()
    foreach($row in $Rows){
        $values=@($row.id,$row.group,$row.adapter,$row.status,$row.outcome,$row.version,$row.failureClass)
        $values+=@([string]$row.observed.Count);$values+=@($row.observed)
        foreach($value in $values){
            if($null -eq $value){[void]$text.Append('-1:')}else{[void]$text.Append($value.Length).Append(':');foreach($unit in $value.ToCharArray()){[void]$text.Append(([int]$unit).ToString('x4'))}}
        }
    }
    return [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($text.ToString())))
}
