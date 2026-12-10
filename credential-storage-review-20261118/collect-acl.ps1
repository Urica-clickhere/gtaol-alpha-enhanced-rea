param([Parameter(Mandatory=$true)][string]$EvidenceFile)
$ErrorActionPreference='Stop'
$root='C:\Alpha_Enhanced'
$items=foreach($path in @($root,(Join-Path $root 'auth.ini'),(Join-Path $root 'Alpha_Enhanced.dll'))){
    $item=Get-Item -LiteralPath $path
    $security=Get-Acl -LiteralPath $path
    $access=[Security.AccessControl.AccessControlSections]::Access
    $sddl=$security.GetSecurityDescriptorSddlForm($access)
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$daclHash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sddl))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
    $rules=@(foreach($rule in $security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        $identity=$rule.IdentityReference.Value
        if($identity -like 'S-1-5-21-*'){$identity='[account-specific SID withheld]'}
        $mask=[int]$rule.FileSystemRights
        [ordered]@{sid=$identity;kind=$rule.AccessControlType.ToString();mask=('0x{0:X8}' -f $mask);
            inherited=$rule.IsInherited;inheritance=$rule.InheritanceFlags.ToString();propagation=$rule.PropagationFlags.ToString();
            applies_to_this_object=(($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0);
            read_data_or_list_directory=(($mask -band 1) -ne 0);write_data_or_create_files=(($mask -band 2) -ne 0);
            delete=(($mask -band 65536) -ne 0)}
    })
    [ordered]@{path=$item.FullName;attributes=$item.Attributes.ToString();rules_protected=$security.AreAccessRulesProtected;
        canonical=$security.AreAccessRulesCanonical;dacl_sddl_sha256=$daclHash;rules=$rules}
}
[ordered]@{evidence_id='ALPHA18-CREDENTIAL-DACL';captured_utc=[DateTime]::UtcNow.ToString('o');
    method='Get-Item and Get-Acl only. No target file contents read, no writes to installation, no impersonation or effective-access test.';
    objects=@($items)} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $EvidenceFile -Encoding UTF8
