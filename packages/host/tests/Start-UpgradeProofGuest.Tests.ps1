#Requires -Version 5.1
<#
.SYNOPSIS
    Comprehensive Windows PowerShell 5.1 test suite for UP-026 Guest Bootstrap.
.DESCRIPTION
    Exercises manifest parsing, strict schema/type/duplicate-key validation, lexical path
    confinement, Windows reserved device names, NTFS junctions/reparse points, streaming SHA-256
    integrity verification, fixed resource limits, non-overwriting atomic result output, and
    non-execution boundaries without requiring Windows Sandbox to be enabled.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repoHostDir = Split-Path -Parent $PSScriptRoot
$bootstrapScriptPath = Join-Path $repoHostDir 'guest\Start-UpgradeProofGuest.ps1'
if (-not (Test-Path -LiteralPath $bootstrapScriptPath)) {
    throw "Bootstrap script not found at $bootstrapScriptPath"
}

. $bootstrapScriptPath

$script:TestPassCount = 0
$script:TestFailCount = 0
$script:TestSkipCount = 0
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false, $true)

function New-TempCaseDir {
    param([Parameter(Mandatory = $true)][string]$Name)
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("up026_ps_{0}_{1}_{2}" -f $Name, $PID, ([Guid]::NewGuid().ToString('N')))
    $null = [System.IO.Directory]::CreateDirectory($dir)
    return $dir
}

function Remove-TreeSafe {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    $attrs = [System.IO.File]::GetAttributes($Path)
    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        if (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
            [System.IO.Directory]::Delete($Path)
        } else {
            [System.IO.File]::Delete($Path)
        }
        return
    }
    if (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
        $di = New-Object System.IO.DirectoryInfo($Path)
        foreach ($entry in $di.GetFileSystemInfos()) {
            Remove-TreeSafe -Path $entry.FullName
        }
        [System.IO.Directory]::Delete($Path)
    } else {
        if (($attrs -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
            [System.IO.File]::SetAttributes($Path, ($attrs -band (-bnot [System.IO.FileAttributes]::ReadOnly)))
        }
        [System.IO.File]::Delete($Path)
    }
}

function New-NtfsJunction {
    param(
        [Parameter(Mandatory = $true)][string]$TargetDir,
        [Parameter(Mandatory = $true)][string]$LinkDir
    )
    $null = & cmd.exe /d /c mklink /J "`"$LinkDir`"" "`"$TargetDir`"" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "mklink /J failed with exit code $LASTEXITCODE"
    }
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $false)][AllowEmptyString()][string]$Content = ''
    )
    $parent = Split-Path -Parent $Path
    if (-not [string]::IsNullOrEmpty($parent) -and -not (Test-Path -LiteralPath $parent)) {
        $null = [System.IO.Directory]::CreateDirectory($parent)
    }
    [System.IO.File]::WriteAllText($Path, $Content, $script:Utf8NoBom)
}

function Get-BytesSha256Lower {
    param([AllowEmptyCollection()][byte[]]$Bytes = @())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-TextSha256Lower {
    param([Parameter(Mandatory = $true)][string]$Text)
    return (Get-BytesSha256Lower -Bytes ($script:Utf8NoBom.GetBytes($Text)))
}

function Read-ResultObject {
    param([Parameter(Mandatory = $true)][string]$OutputRoot)
    $resultPath = Join-Path $OutputRoot 'guest-result.json'
    if (-not (Test-Path -LiteralPath $resultPath)) {
        throw "Expected guest-result.json to exist at $resultPath"
    }
    $rawBytes = [System.IO.File]::ReadAllBytes($resultPath)
    if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
        throw 'guest-result.json must not include a UTF-8 BOM'
    }
    if ($rawBytes.Length -gt 65536) {
        throw 'guest-result.json exceeded 64 KiB bound'
    }
    $node = ConvertFrom-UpgradeProofStrictJson -Bytes $rawBytes
    if ($node.Type -ne 'Object') {
        throw 'guest-result.json root is not an object'
    }
    return $node.Value
}

function New-ValidBaselineWorkspace {
    param([Parameter(Mandatory = $true)][string]$CaseName)

    $root = New-TempCaseDir -Name $CaseName
    $inDir = Join-Path $root 'input'
    $outDir = Join-Path $root 'output'
    $null = [System.IO.Directory]::CreateDirectory($inDir)
    $null = [System.IO.Directory]::CreateDirectory((Join-Path $inDir 'artifacts'))
    $null = [System.IO.Directory]::CreateDirectory((Join-Path $inDir 'scripts'))
    $null = [System.IO.Directory]::CreateDirectory($outDir)

    $contractText = '{"schema_version":1,"project":{"id":"sample-notes"}}'
    $contractPath = Join-Path $inDir 'contract.snapshot.json'
    Write-Utf8NoBom -Path $contractPath -Content $contractText
    $contractBytes = $script:Utf8NoBom.GetBytes($contractText)

    $installerText = 'MZ-fake-installer-payload'
    $installerPath = Join-Path $inDir 'artifacts\app-1.0.0.exe'
    Write-Utf8NoBom -Path $installerPath -Content $installerText
    $installerBytes = $script:Utf8NoBom.GetBytes($installerText)

    $scriptText = 'Write-Output "never executed"'
    $scriptFilePath = Join-Path $inDir 'scripts\install-previous.ps1'
    Write-Utf8NoBom -Path $scriptFilePath -Content $scriptText
    $scriptBytes = $script:Utf8NoBom.GetBytes($scriptText)

    $manifestObj = @{
        manifest_version = 1
        run_id = 'run_sample_001'
        contract_snapshot = @{
            path = 'contract.snapshot.json'
            size_bytes = $contractBytes.Length
            sha256 = (Get-BytesSha256Lower -Bytes $contractBytes)
        }
        files = @(
            @{
                path = 'artifacts/app-1.0.0.exe'
                kind = 'installer'
                size_bytes = $installerBytes.Length
                sha256 = (Get-BytesSha256Lower -Bytes $installerBytes)
            },
            @{
                path = 'scripts/install-previous.ps1'
                kind = 'script'
                size_bytes = $scriptBytes.Length
                sha256 = (Get-BytesSha256Lower -Bytes $scriptBytes)
            }
        )
    }
    $manifestJson = ($manifestObj | ConvertTo-Json -Depth 6)
    Write-Utf8NoBom -Path (Join-Path $inDir 'manifest.json') -Content $manifestJson

    return [pscustomobject]@{
        Root           = $root
        InputRoot      = $inDir
        OutputRoot     = $outDir
        ContractSha256 = (Get-BytesSha256Lower -Bytes $contractBytes)
        TotalBytes     = ($contractBytes.Length + $installerBytes.Length + $scriptBytes.Length)
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Assert-Equal {
    param([AllowNull()][object]$Actual, [AllowNull()][object]$Expected, [string]$Label)
    if ($Actual -cne $Expected -and $Actual -ne $Expected) {
        throw "Assertion failed ($Label): expected <$Expected> but got <$Actual>"
    }
}

function Invoke-TestCase {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    try {
        & $Body
        $script:TestPassCount++
        Write-Host ("[PASS] {0}" -f $Name)
    } catch {
        $script:TestFailCount++
        Write-Host ("[FAIL] {0}: {1}" -f $Name, $_.Exception.Message)
    }
}

function Skip-TestCase {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Reason
    )
    $script:TestSkipCount++
    Write-Host ("[SKIP] {0}: {1}" -f $Name, $Reason)
}

# --- 1. Valid manifest produces READY ---
Invoke-TestCase '01_valid_manifest_and_staged_control_script_produces_READY' {
    $ws = New-ValidBaselineWorkspace -CaseName 'valid_01'
    try {
        # Include the control script at scripts/Start-UpgradeProofGuest.ps1 as real staging does.
        [System.IO.File]::Copy($bootstrapScriptPath, (Join-Path $ws.InputRoot 'scripts\Start-UpgradeProofGuest.ps1'))

        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
        Assert-Equal $code 0 'exit code'
        $res = Read-ResultObject -OutputRoot $ws.OutputRoot
        Assert-Equal $res['result_version'].Value ([Int64]1) 'result_version'
        Assert-Equal $res['run_id'].Value 'run_sample_001' 'run_id'
        Assert-Equal $res['bootstrap_status'].Value 'READY' 'bootstrap_status'
        Assert-Equal $res['contract_sha256'].Value $ws.ContractSha256 'contract_sha256'
        Assert-Equal $res['verified_file_count'].Value ([Int64]3) 'verified_file_count'
        Assert-Equal $res['verified_total_bytes'].Value ([Int64]$ws.TotalBytes) 'verified_total_bytes'
        Assert-Equal $res['error_code'].Type 'Null' 'error_code is null'
        Assert-True ($res['completed_at_utc'].Value -match '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z$') 'UTC Z timestamp'
    } finally {
        Remove-TreeSafe -Path $ws.Root
    }
}

# --- 2. Missing manifest ---
Invoke-TestCase '02_missing_manifest_emits_MISSING_FILE_and_nonzero' {
    $ws = New-ValidBaselineWorkspace -CaseName 'missing_manifest'
    try {
        [System.IO.File]::Delete((Join-Path $ws.InputRoot 'manifest.json'))
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
        Assert-Equal $code 2 'exit code'
        $res = Read-ResultObject -OutputRoot $ws.OutputRoot
        Assert-Equal $res['bootstrap_status'].Value 'FAILED' 'status'
        Assert-Equal $res['error_code'].Value 'MISSING_FILE' 'error_code'
        Assert-Equal $res['run_id'].Type 'Null' 'run_id null'
        Assert-Equal $res['manifest_sha256'].Type 'Null' 'manifest_sha256 null'
        Assert-Equal $res['contract_sha256'].Type 'Null' 'contract_sha256 null'
    } finally {
        Remove-TreeSafe -Path $ws.Root
    }
}

# --- 3. Empty, malformed, or oversized JSON ---
Invoke-TestCase '03_empty_malformed_and_oversized_manifest_rejected' {
    $badBodies = @(
        '',
        '   ',
        '{',
        '[1,2]',
        '{"manifest_version":1,"run_id":"run_ok","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":1,"sha256":"' + ('a' * 64) + '"},"files":[]} trailing',
        '{"manifest_version":1,"run_id":"run_ok\uD800","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":1,"sha256":"' + ('a' * 64) + '"},"files":[]}',
        ('[' * 20) + '1' + (']' * 20)
    )
    foreach ($body in $badBodies) {
        $ws = New-ValidBaselineWorkspace -CaseName 'bad_json'
        try {
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $body
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'malformed exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'INVALID_MANIFEST' 'malformed error_code'
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }

    # Oversized manifest (> 1 MiB)
    $wsBig = New-ValidBaselineWorkspace -CaseName 'oversized_manifest'
    try {
        $oversized = (' ' * 1048577)
        Write-Utf8NoBom -Path (Join-Path $wsBig.InputRoot 'manifest.json') -Content $oversized
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsBig.InputRoot -OutputRoot $wsBig.OutputRoot
        Assert-Equal $code 2 'oversized exit code'
        $res = Read-ResultObject -OutputRoot $wsBig.OutputRoot
        Assert-Equal $res['error_code'].Value 'RESOURCE_LIMIT_EXCEEDED' 'oversized error_code'
        Assert-Equal $res['manifest_sha256'].Type 'Null' 'manifest_sha256 null when oversized'
    } finally {
        Remove-TreeSafe -Path $wsBig.Root
    }
}

# --- 4. Unsupported manifest version ---
Invoke-TestCase '04_unsupported_manifest_version_rejected' {
    foreach ($ver in @(0, 2, -1, 99)) {
        $ws = New-ValidBaselineWorkspace -CaseName 'bad_ver'
        try {
            $json = "{`"manifest_version`":$ver,`"run_id`":`"run_v`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[]}"
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'UNSUPPORTED_MANIFEST_VERSION' "version $ver"
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }
}

# --- 5, 6, 7. Missing required fields, unknown fields, wrong JSON types ---
Invoke-TestCase '05_06_07_missing_fields_unknown_fields_and_wrong_types_rejected' {
    $cases = @(
        '{"manifest_version":1,"run_id":"run_a","files":[]}',
        '{"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[],"command":"calc.exe"}',
        '{"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '","extra":1},"files":[]}',
        '{"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[{"path":"artifacts/a.exe","kind":"installer","size_bytes":1,"sha256":"' + ('b'*64) + '","exec":true}]}',
        '{"manifest_version":"1","run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":1.0,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":true,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10.5,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":1,"run_id":123,"contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":{}}'
    )
    foreach ($json in $cases) {
        $ws = New-ValidBaselineWorkspace -CaseName 'schema_bad'
        try {
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'INVALID_MANIFEST' "case $json"
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }
}

# --- 8. Duplicate JSON object keys (including unicode escape collision) ---
Invoke-TestCase '08_duplicate_json_object_keys_rejected_including_unicode_escapes' {
    $dupCases = @(
        '{"manifest_version":1,"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":1,"run_id":"run_a","run\u005fid":"run_b","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"sha256":"' + ('a'*64) + '"},"files":[]}',
        '{"manifest_version":1,"run_id":"run_a","contract_snapshot":{"path":"contract.snapshot.json","size_bytes":10,"size_bytes":20,"sha256":"' + ('a'*64) + '"},"files":[]}'
    )
    foreach ($json in $dupCases) {
        $ws = New-ValidBaselineWorkspace -CaseName 'dup_keys'
        try {
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'INVALID_MANIFEST' 'duplicate json key'
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }
}

# --- 9. Invalid run_id ---
Invoke-TestCase '09_invalid_run_id_rejected_and_not_echoed_in_result' {
    $badIds = @('', 'a', ' run_a', 'run_a ', '../escape', 'run..bad', 'run_bad.', 'CON', 'com1.log', ('r' * 65), 'run$bad')
    foreach ($rid in $badIds) {
        $ws = New-ValidBaselineWorkspace -CaseName 'bad_run_id'
        try {
            $escapedRid = $rid.Replace('\', '\\').Replace('"', '\"')
            $json = "{`"manifest_version`":1,`"run_id`":`"$escapedRid`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[]}"
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'INVALID_RUN_ID' "run_id $rid"
            Assert-Equal $res['run_id'].Type 'Null' 'invalid run_id must not be echoed'
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }
}

# --- 10. Duplicate file paths & control-asset listings ---
Invoke-TestCase '10_duplicate_and_case_colliding_manifest_paths_rejected' {
    $dupPathPairs = @(
        @('artifacts/app.exe', 'artifacts/app.exe'),
        @('artifacts/App.exe', 'artifacts/app.exe'),
        @('artifacts\App.exe', 'artifacts/app.exe')
    )
    foreach ($pair in $dupPathPairs) {
        $ws = New-ValidBaselineWorkspace -CaseName 'dup_paths'
        try {
            $p1 = $pair[0].Replace('\', '\\')
            $p2 = $pair[1].Replace('\', '\\')
            $json = "{`"manifest_version`":1,`"run_id`":`"run_dup`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[{`"path`":`"$p1`",`"kind`":`"installer`",`"size_bytes`":1,`"sha256`":`"$('b'*64)`"},{`"path`":`"$p2`",`"kind`":`"installer`",`"size_bytes`":1,`"sha256`":`"$('b'*64)`"}]}"
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'DUPLICATE_PATH' 'duplicate path'
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }

    # Listing manifest.json or Start-UpgradeProofGuest.ps1 in files[] is rejected.
    foreach ($reserved in @('manifest.json', 'scripts/Start-UpgradeProofGuest.ps1')) {
        $ws = New-ValidBaselineWorkspace -CaseName 'self_list'
        try {
            $json = "{`"manifest_version`":1,`"run_id`":`"run_self`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[{`"path`":`"$reserved`",`"kind`":`"script`",`"size_bytes`":1,`"sha256`":`"$('b'*64)`"}]}"
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'INVALID_MANIFEST' "listing $reserved"
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }
}

# --- 11 & 12. Malformed SHA-256 and missing contract snapshot ---
Invoke-TestCase '11_12_malformed_sha256_and_missing_contract_snapshot_rejected' {
    foreach ($badSha in @('', ('a' * 63), ('a' * 65), ('z' * 64), ('sha256:' + ('a' * 64)))) {
        $ws = New-ValidBaselineWorkspace -CaseName 'bad_sha'
        try {
            $json = "{`"manifest_version`":1,`"run_id`":`"run_sha`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$badSha`"},`"files`":[]}"
            Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
            Assert-Equal $code 2 'exit code'
            $res = Read-ResultObject -OutputRoot $ws.OutputRoot
            Assert-Equal $res['error_code'].Value 'INVALID_MANIFEST' "bad sha $badSha"
        } finally {
            Remove-TreeSafe -Path $ws.Root
        }
    }

    $wsMissing = New-ValidBaselineWorkspace -CaseName 'missing_contract'
    try {
        [System.IO.File]::Delete((Join-Path $wsMissing.InputRoot 'contract.snapshot.json'))
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsMissing.InputRoot -OutputRoot $wsMissing.OutputRoot
        Assert-Equal $code 2 'exit code'
        $res = Read-ResultObject -OutputRoot $wsMissing.OutputRoot
        Assert-Equal $res['error_code'].Value 'MISSING_FILE' 'missing contract snapshot'
        Assert-Equal $res['contract_sha256'].Type 'Null' 'contract_sha256 null'
    } finally {
        Remove-TreeSafe -Path $wsMissing.Root
    }
}

# --- 13-17, 19. Path safety matrix ---
Invoke-TestCase '13_to_17_and_19_unsafe_paths_and_escapes_rejected' {
    $unsafePaths = @(
        '/etc/passwd',
        '\Windows\System32\cmd.exe',
        'C:\Users\demo\setup.exe',
        'c:/users/demo/setup.exe',
        'D:relative.exe',
        '\\fileserver\share\setup.exe',
        '//fileserver/share/setup.exe',
        '\\?\C:\Windows\win.ini',
        '\\.\PhysicalDrive0',
        '..',
        '../secret.txt',
        'artifacts/../../secret.txt',
        'artifacts\..\..\secret.txt',
        '.',
        './artifacts/setup.exe',
        'artifacts/./setup.exe',
        'artifacts//setup.exe',
        'artifacts/sub/',
        'artifacts\sub\',
        'artifacts/setup.exe:Zone.Identifier',
        'state.json:$DATA',
        'CON',
        'artifacts/CON',
        'artifacts/con.exe',
        'artifacts/Nul.json',
        'artifacts/LPT1.txt',
        'artifacts/com9',
        'artifacts/trailing-dot.',
        'artifacts/dir./file.json',
        'artifacts/dir /file.json',
        'artifacts/file ',
        ' artifacts/file',
        'artifacts/bad*glob.json',
        'artifacts/bad<pipe>.json',
        ('a' * 261)
    )

    foreach ($bad in $unsafePaths) {
        $threw = $false
        try {
            $null = Test-UpgradeProofRelativePath -RawPath $bad
        } catch {
            $parsed = Parse-UpgradeProofError -Exception $_.Exception
            Assert-True ($null -ne $parsed) "expected structured error for $bad"
            Assert-Equal $parsed.Code 'INVALID_PATH' "code for $bad"
            $threw = $true
        }
        Assert-True $threw "must reject unsafe relative path: $bad"
    }

    # Verify via full bootstrap entrypoint as well.
    $ws = New-ValidBaselineWorkspace -CaseName 'unsafe_path_e2e'
    try {
        $json = "{`"manifest_version`":1,`"run_id`":`"run_path`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":50,`"sha256`":`"$($ws.ContractSha256)`"},`"files`":[{`"path`":`"artifacts/../../outside.txt`",`"kind`":`"other`",`"size_bytes`":1,`"sha256`":`"$('b'*64)`"}]}"
        Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $json
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
        Assert-Equal $code 2 'exit code'
        $res = Read-ResultObject -OutputRoot $ws.OutputRoot
        Assert-Equal $res['error_code'].Value 'INVALID_PATH' 'traversal error code'
    } finally {
        Remove-TreeSafe -Path $ws.Root
    }
}

# --- 18. Junction / reparse-point rejection ---
Invoke-TestCase '18_ntfs_junction_in_input_tree_and_input_root_rejected' {
    $ws = New-ValidBaselineWorkspace -CaseName 'junction_input'
    $outside = New-TempCaseDir -Name 'junction_outside'
    try {
        Write-Utf8NoBom -Path (Join-Path $outside 'secret.txt') -Content 'secret'
        $secretSha = Get-TextSha256Lower -Text 'secret'

        # Case A: Junction on a listed subdirectory inside input/.
        [System.IO.File]::Delete((Join-Path $ws.InputRoot 'artifacts\app-1.0.0.exe'))
        [System.IO.File]::Delete((Join-Path $ws.InputRoot 'scripts\install-previous.ps1'))
        $juncSub = Join-Path $ws.InputRoot 'artifacts\linked'
        New-NtfsJunction -TargetDir $outside -LinkDir $juncSub
        $contractBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'contract.snapshot.json'))
        $manifest = @{
            manifest_version = 1
            run_id = 'run_junc'
            contract_snapshot = @{
                path = 'contract.snapshot.json'
                size_bytes = $contractBytes.Length
                sha256 = (Get-BytesSha256Lower -Bytes $contractBytes)
            }
            files = @(
                @{
                    path = 'artifacts/linked/secret.txt'
                    kind = 'other'
                    size_bytes = 6
                    sha256 = $secretSha
                }
            )
        } | ConvertTo-Json -Depth 6
        Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content $manifest

        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
        Assert-Equal $code 2 'junction listed exit code'
        $res = Read-ResultObject -OutputRoot $ws.OutputRoot
        Assert-Equal $res['error_code'].Value 'REPARSE_POINT_REJECTED' 'junction error code'
    } finally {
        Remove-TreeSafe -Path $ws.Root
        Remove-TreeSafe -Path $outside
    }

    # Case B: Unlisted junction present in input/ must be rejected during enumeration without following.
    $ws2 = New-ValidBaselineWorkspace -CaseName 'junction_unlisted'
    $outside2 = New-TempCaseDir -Name 'junction_outside2'
    try {
        Write-Utf8NoBom -Path (Join-Path $outside2 'trap.txt') -Content 'trap'
        New-NtfsJunction -TargetDir $outside2 -LinkDir (Join-Path $ws2.InputRoot 'rogue_junc')
        $code2 = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws2.InputRoot -OutputRoot $ws2.OutputRoot
        Assert-Equal $code2 2 'unlisted junction exit code'
        $res2 = Read-ResultObject -OutputRoot $ws2.OutputRoot
        Assert-Equal $res2['error_code'].Value 'REPARSE_POINT_REJECTED' 'unlisted junction error code'
    } finally {
        Remove-TreeSafe -Path $ws2.Root
        Remove-TreeSafe -Path $outside2
    }

    # Case C: InputRoot itself is a junction.
    $ws3 = New-ValidBaselineWorkspace -CaseName 'junction_root'
    $juncRootHolder = New-TempCaseDir -Name 'junction_root_holder'
    try {
        $juncInput = Join-Path $juncRootHolder 'in_link'
        New-NtfsJunction -TargetDir $ws3.InputRoot -LinkDir $juncInput
        $code3 = Invoke-UpgradeProofGuestBootstrap -InputRoot $juncInput -OutputRoot $ws3.OutputRoot
        Assert-Equal $code3 2 'junction input root exit code'
        $res3 = Read-ResultObject -OutputRoot $ws3.OutputRoot
        Assert-Equal $res3['error_code'].Value 'REPARSE_POINT_REJECTED' 'junction input root error code'
    } finally {
        Remove-TreeSafe -Path $juncRootHolder
        Remove-TreeSafe -Path $ws3.Root
    }
}

# --- 20 & 21. Missing listed file and extra unlisted file ---
Invoke-TestCase '20_21_missing_listed_file_and_extra_unlisted_file_rejected' {
    $wsMissing = New-ValidBaselineWorkspace -CaseName 'missing_payload'
    try {
        [System.IO.File]::Delete((Join-Path $wsMissing.InputRoot 'artifacts\app-1.0.0.exe'))
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsMissing.InputRoot -OutputRoot $wsMissing.OutputRoot
        Assert-Equal $code 2 'missing payload exit code'
        $res = Read-ResultObject -OutputRoot $wsMissing.OutputRoot
        Assert-Equal $res['error_code'].Value 'MISSING_FILE' 'missing payload error code'
    } finally {
        Remove-TreeSafe -Path $wsMissing.Root
    }

    $wsExtra = New-ValidBaselineWorkspace -CaseName 'extra_file'
    try {
        Write-Utf8NoBom -Path (Join-Path $wsExtra.InputRoot 'artifacts\unexpected.exe') -Content 'unexpected'
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsExtra.InputRoot -OutputRoot $wsExtra.OutputRoot
        Assert-Equal $code 2 'extra file exit code'
        $res = Read-ResultObject -OutputRoot $wsExtra.OutputRoot
        Assert-Equal $res['error_code'].Value 'UNEXPECTED_FILE' 'extra file error code'
    } finally {
        Remove-TreeSafe -Path $wsExtra.Root
    }
}

# --- 22. Case-colliding filesystem entries (NTFS case-sensitivity if permitted) ---
$wsCaseCheck = New-TempCaseDir -Name 'case_fs_probe'
$caseDirSupported = $false
try {
    $null = & fsutil.exe file setCaseSensitiveInfo $wsCaseCheck enable 2>&1
    $queryOut = (& fsutil.exe file queryCaseSensitiveInfo $wsCaseCheck 2>&1) -join ' '
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($queryOut -match 'enabled' -and $null -ne $pyCmd) {
        $caseDirSupported = $true
    }
} catch {
    $caseDirSupported = $false
} finally {
    Remove-TreeSafe -Path $wsCaseCheck
}

if ($caseDirSupported) {
    Invoke-TestCase '22_ntfs_case_colliding_entries_rejected' {
        $ws = New-TempCaseDir -Name 'case_collision'
        $inDir = Join-Path $ws 'input'
        $outDir = Join-Path $ws 'output'
        $artDir = Join-Path $inDir 'artifacts'
        $null = [System.IO.Directory]::CreateDirectory($inDir)
        $null = [System.IO.Directory]::CreateDirectory($artDir)
        $null = [System.IO.Directory]::CreateDirectory($outDir)
        try {
            $null = & fsutil.exe file setCaseSensitiveInfo $artDir enable 2>&1
            $queryArt = (& fsutil.exe file queryCaseSensitiveInfo $artDir 2>&1) -join ' '
            Assert-True ($queryArt -match 'enabled') 'artifacts directory case sensitivity enabled'

            $contractText = '{"schema_version":1}'
            Write-Utf8NoBom -Path (Join-Path $inDir 'contract.snapshot.json') -Content $contractText
            $cBytes = $script:Utf8NoBom.GetBytes($contractText)

            $firstTarget = Join-Path $artDir 'app-1.0.0.exe'
            $secondTarget = Join-Path $artDir 'APP-1.0.0.EXE'
            $pyScript = 'import ctypes,sys; h=ctypes.windll.kernel32.CreateFileW(sys.argv[1],0x40000000,0,None,1,0x01000000,None); assert h not in (-1,0), ctypes.GetLastError(); data=bytes([100,117,112]); ctypes.windll.kernel32.WriteFile(h,data,len(data),ctypes.byref(ctypes.c_uint32()),None); ctypes.windll.kernel32.CloseHandle(h)'
            $null = & python -c $pyScript $firstTarget
            Assert-Equal $LASTEXITCODE 0 'create first POSIX file'
            $null = & python -c $pyScript $secondTarget
            Assert-Equal $LASTEXITCODE 0 'create second POSIX case-colliding file'

            $pSha = Get-BytesSha256Lower -Bytes ([byte[]]@(100, 117, 112))
            $manifestJson = "{`"manifest_version`":1,`"run_id`":`"run_case_col`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":$($cBytes.Length),`"sha256`":`"$(Get-BytesSha256Lower -Bytes $cBytes)`"},`"files`":[{`"path`":`"artifacts/app-1.0.0.exe`",`"kind`":`"installer`",`"size_bytes`":3,`"sha256`":`"$pSha`"}]}"
            Write-Utf8NoBom -Path (Join-Path $inDir 'manifest.json') -Content $manifestJson

            $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $inDir -OutputRoot $outDir
            Assert-Equal $code 2 'case collision exit code'
            $res = Read-ResultObject -OutputRoot $outDir
            Assert-Equal $res['error_code'].Value 'DUPLICATE_PATH' 'case collision error code'
        } finally {
            Remove-TreeSafe -Path $ws
        }
    }
} else {
    Skip-TestCase '22_ntfs_case_colliding_entries_rejected' 'NTFS per-directory case sensitivity or POSIX file creation helper unavailable on this host'
}

# --- 23-28. Size match/mismatch, SHA-256 match/mismatch, empty file, Unicode filename ---
Invoke-TestCase '23_to_28_size_hash_empty_file_and_unicode_filename' {
    # Size mismatch
    $wsSize = New-ValidBaselineWorkspace -CaseName 'size_mismatch'
    try {
        Write-Utf8NoBom -Path (Join-Path $wsSize.InputRoot 'artifacts\app-1.0.0.exe') -Content 'changed-size-definitely-longer-bytes'
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsSize.InputRoot -OutputRoot $wsSize.OutputRoot
        Assert-Equal $code 2 'size mismatch exit code'
        $res = Read-ResultObject -OutputRoot $wsSize.OutputRoot
        Assert-Equal $res['error_code'].Value 'SIZE_MISMATCH' 'size mismatch'
    } finally {
        Remove-TreeSafe -Path $wsSize.Root
    }

    # Hash mismatch
    $wsHash = New-ValidBaselineWorkspace -CaseName 'hash_mismatch'
    try {
        $sameLen = 'XZ-fake-installer-payload'
        Assert-Equal $sameLen.Length ('MZ-fake-installer-payload').Length 'equal len'
        Write-Utf8NoBom -Path (Join-Path $wsHash.InputRoot 'artifacts\app-1.0.0.exe') -Content $sameLen
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsHash.InputRoot -OutputRoot $wsHash.OutputRoot
        Assert-Equal $code 2 'hash mismatch exit code'
        $res = Read-ResultObject -OutputRoot $wsHash.OutputRoot
        Assert-Equal $res['error_code'].Value 'HASH_MISMATCH' 'hash mismatch'
    } finally {
        Remove-TreeSafe -Path $wsHash.Root
    }

    # Empty payload file + Unicode filename + uppercase SHA-256 in manifest normalized lowercase in result
    $wsUni = New-ValidBaselineWorkspace -CaseName 'empty_unicode'
    try {
        $emptyPath = Join-Path $wsUni.InputRoot 'artifacts\empty.dat'
        [System.IO.File]::WriteAllBytes($emptyPath, @())

        $uniName = "donn$([char]0x00E9)es-$([char]0x65E5)$([char]0x672C)$([char]0x8A9E).bin"
        $uniPath = Join-Path $wsUni.InputRoot "artifacts\$uniName"
        $uniContent = 'unicode-payload'
        Write-Utf8NoBom -Path $uniPath -Content $uniContent

        $contractBytes = [System.IO.File]::ReadAllBytes((Join-Path $wsUni.InputRoot 'contract.snapshot.json'))
        $installerBytes = [System.IO.File]::ReadAllBytes((Join-Path $wsUni.InputRoot 'artifacts\app-1.0.0.exe'))
        $scriptBytes = [System.IO.File]::ReadAllBytes((Join-Path $wsUni.InputRoot 'scripts\install-previous.ps1'))

        $manifestObj = @{
            manifest_version = 1
            run_id = 'run_unicode_empty'
            contract_snapshot = @{
                path = 'contract.snapshot.json'
                size_bytes = $contractBytes.Length
                sha256 = (Get-BytesSha256Lower -Bytes $contractBytes).ToUpperInvariant()
            }
            files = @(
                @{
                    path = 'artifacts/app-1.0.0.exe'
                    kind = 'installer'
                    size_bytes = $installerBytes.Length
                    sha256 = (Get-BytesSha256Lower -Bytes $installerBytes)
                },
                @{
                    path = 'artifacts/empty.dat'
                    kind = 'fixture'
                    size_bytes = 0
                    sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
                },
                @{
                    path = "artifacts/$uniName"
                    kind = 'other'
                    size_bytes = $script:Utf8NoBom.GetByteCount($uniContent)
                    sha256 = (Get-TextSha256Lower -Text $uniContent)
                },
                @{
                    path = 'scripts/install-previous.ps1'
                    kind = 'script'
                    size_bytes = $scriptBytes.Length
                    sha256 = (Get-BytesSha256Lower -Bytes $scriptBytes)
                }
            )
        }
        Write-Utf8NoBom -Path (Join-Path $wsUni.InputRoot 'manifest.json') -Content ($manifestObj | ConvertTo-Json -Depth 6)

        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsUni.InputRoot -OutputRoot $wsUni.OutputRoot
        Assert-Equal $code 0 'unicode + empty exit code'
        $res = Read-ResultObject -OutputRoot $wsUni.OutputRoot
        Assert-Equal $res['bootstrap_status'].Value 'READY' 'READY'
        Assert-Equal $res['verified_file_count'].Value ([Int64]5) '5 verified files'
        Assert-True ($res['contract_sha256'].Value -cmatch '^[0-9a-f]{64}$') 'contract_sha256 normalized lowercase'
    } finally {
        Remove-TreeSafe -Path $wsUni.Root
    }
}

# --- 29. Bounded large file processed using streaming reads ---
Invoke-TestCase '29_bounded_large_file_streaming_sha256' {
    $ws = New-ValidBaselineWorkspace -CaseName 'stream_large'
    try {
        # 8 MiB file (> 128 x 64 KiB stream chunks) verifies multi-chunk TransformBlock/TransformFinalBlock streaming.
        $largePath = Join-Path $ws.InputRoot 'artifacts\large-installer.bin'
        $chunk = New-Object byte[] 65536
        for ($i = 0; $i -lt $chunk.Length; $i++) { $chunk[$i] = [byte]($i % 251) }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [System.IO.File]::Create($largePath)
        try {
            for ($c = 0; $c -lt 128; $c++) {
                $fs.Write($chunk, 0, $chunk.Length)
                $null = $sha.TransformBlock($chunk, 0, $chunk.Length, $null, 0)
            }
            $null = $sha.TransformFinalBlock($chunk, 0, 0)
        } finally {
            $fs.Dispose()
        }
        $expectedSha = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
        $sha.Dispose()

        $contractBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'contract.snapshot.json'))
        $installerBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'artifacts\app-1.0.0.exe'))
        $scriptBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'scripts\install-previous.ps1'))

        $manifestObj = @{
            manifest_version = 1
            run_id = 'run_stream_8m'
            contract_snapshot = @{
                path = 'contract.snapshot.json'
                size_bytes = $contractBytes.Length
                sha256 = (Get-BytesSha256Lower -Bytes $contractBytes)
            }
            files = @(
                @{
                    path = 'artifacts/app-1.0.0.exe'
                    kind = 'installer'
                    size_bytes = $installerBytes.Length
                    sha256 = (Get-BytesSha256Lower -Bytes $installerBytes)
                },
                @{
                    path = 'artifacts/large-installer.bin'
                    kind = 'installer'
                    size_bytes = 8388608
                    sha256 = $expectedSha
                },
                @{
                    path = 'scripts/install-previous.ps1'
                    kind = 'script'
                    size_bytes = $scriptBytes.Length
                    sha256 = (Get-BytesSha256Lower -Bytes $scriptBytes)
                }
            )
        }
        Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content ($manifestObj | ConvertTo-Json -Depth 6)

        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
        Assert-Equal $code 0 'streaming 8 MiB file exit code'
        $res = Read-ResultObject -OutputRoot $ws.OutputRoot
        Assert-Equal $res['bootstrap_status'].Value 'READY' 'READY'
        Assert-Equal $res['verified_total_bytes'].Value ([Int64]($ws.TotalBytes + 8388608)) 'verified_total_bytes'
    } finally {
        Remove-TreeSafe -Path $ws.Root
    }
}

# --- 30, 31, 32, 33. Max file count, max individual size, max aggregate size, encoding & result bounds ---
Invoke-TestCase '30_to_33_resource_limits_encoding_and_result_size_bounds' {
    # 512 payload files succeeds; 513 payload files fails.
    $ws512 = New-ValidBaselineWorkspace -CaseName 'max_512'
    try {
        [System.IO.File]::Delete((Join-Path $ws512.InputRoot 'artifacts\app-1.0.0.exe'))
        [System.IO.File]::Delete((Join-Path $ws512.InputRoot 'scripts\install-previous.ps1'))
        $emptySha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        $entries = New-Object 'System.Collections.Generic.List[object]'
        for ($i = 0; $i -lt 512; $i++) {
            $rel = "artifacts/f_$i.bin"
            [System.IO.File]::WriteAllBytes((Join-Path $ws512.InputRoot "artifacts\f_$i.bin"), @())
            $entries.Add(@{ path = $rel; kind = 'other'; size_bytes = 0; sha256 = $emptySha })
        }
        $contractBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws512.InputRoot 'contract.snapshot.json'))
        $manifest512 = @{
            manifest_version = 1
            run_id = 'run_512'
            contract_snapshot = @{
                path = 'contract.snapshot.json'
                size_bytes = $contractBytes.Length
                sha256 = (Get-BytesSha256Lower -Bytes $contractBytes)
            }
            files = $entries.ToArray()
        } | ConvertTo-Json -Depth 6
        Write-Utf8NoBom -Path (Join-Path $ws512.InputRoot 'manifest.json') -Content $manifest512
        $code512 = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws512.InputRoot -OutputRoot $ws512.OutputRoot
        Assert-Equal $code512 0 '512 files allowed'
        $res512 = Read-ResultObject -OutputRoot $ws512.OutputRoot
        Assert-Equal $res512['verified_file_count'].Value ([Int64]513) '512 + 1 contract'
    } finally {
        Remove-TreeSafe -Path $ws512.Root
    }

    $ws513 = New-ValidBaselineWorkspace -CaseName 'over_512'
    try {
        $emptySha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        $entries = for ($i = 0; $i -lt 513; $i++) {
            @{ path = "artifacts/f_$i.bin"; kind = 'other'; size_bytes = 0; sha256 = $emptySha }
        }
        $manifest513 = @{
            manifest_version = 1
            run_id = 'run_513'
            contract_snapshot = @{
                path = 'contract.snapshot.json'
                size_bytes = 10
                sha256 = ('a' * 64)
            }
            files = $entries
        } | ConvertTo-Json -Depth 6
        Write-Utf8NoBom -Path (Join-Path $ws513.InputRoot 'manifest.json') -Content $manifest513
        $code513 = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws513.InputRoot -OutputRoot $ws513.OutputRoot
        Assert-Equal $code513 2 '513 files rejected'
        $res513 = Read-ResultObject -OutputRoot $ws513.OutputRoot
        Assert-Equal $res513['error_code'].Value 'RESOURCE_LIMIT_EXCEEDED' '513 limit'
    } finally {
        Remove-TreeSafe -Path $ws513.Root
    }

    # Individual size > 4 GiB and aggregate size > 8 GiB rejected
    $ws4g = New-ValidBaselineWorkspace -CaseName 'over_4g'
    try {
        $json4g = "{`"manifest_version`":1,`"run_id`":`"run_4g`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[{`"path`":`"artifacts/huge.exe`",`"kind`":`"installer`",`"size_bytes`":4294967297,`"sha256`":`"$('b'*64)`"}]}"
        Write-Utf8NoBom -Path (Join-Path $ws4g.InputRoot 'manifest.json') -Content $json4g
        $code4g = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws4g.InputRoot -OutputRoot $ws4g.OutputRoot
        Assert-Equal $code4g 2 '4GiB+1 rejected'
        $res4g = Read-ResultObject -OutputRoot $ws4g.OutputRoot
        Assert-Equal $res4g['error_code'].Value 'RESOURCE_LIMIT_EXCEEDED' '4GiB limit'
    } finally {
        Remove-TreeSafe -Path $ws4g.Root
    }

    $ws8g = New-ValidBaselineWorkspace -CaseName 'over_8g'
    try {
        $json8g = "{`"manifest_version`":1,`"run_id`":`"run_8g`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[{`"path`":`"artifacts/b1.bin`",`"kind`":`"installer`",`"size_bytes`":3000000000,`"sha256`":`"$('b'*64)`"},{`"path`":`"artifacts/b2.bin`",`"kind`":`"installer`",`"size_bytes`":3000000000,`"sha256`":`"$('c'*64)`"},{`"path`":`"artifacts/b3.bin`",`"kind`":`"installer`",`"size_bytes`":3000000000,`"sha256`":`"$('d'*64)`"}]}"
        Write-Utf8NoBom -Path (Join-Path $ws8g.InputRoot 'manifest.json') -Content $json8g
        $code8g = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws8g.InputRoot -OutputRoot $ws8g.OutputRoot
        Assert-Equal $code8g 2 'aggregate > 8GiB rejected'
        $res8g = Read-ResultObject -OutputRoot $ws8g.OutputRoot
        Assert-Equal $res8g['error_code'].Value 'RESOURCE_LIMIT_EXCEEDED' '8GiB limit'
    } finally {
        Remove-TreeSafe -Path $ws8g.Root
    }

    # UTF-8 BOM and invalid UTF-8 bytes in manifest rejected; oversized result rejected
    $wsEnc = New-ValidBaselineWorkspace -CaseName 'encoding'
    try {
        $bomUtf8 = New-Object System.Text.UTF8Encoding($true, $true)
        $validJson = [System.IO.File]::ReadAllText((Join-Path $wsEnc.InputRoot 'manifest.json'), $script:Utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $wsEnc.InputRoot 'manifest.json'), $validJson, $bomUtf8)
        $codeBom = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsEnc.InputRoot -OutputRoot $wsEnc.OutputRoot
        Assert-Equal $codeBom 2 'BOM rejected'
        $resBom = Read-ResultObject -OutputRoot $wsEnc.OutputRoot
        Assert-Equal $resBom['error_code'].Value 'INVALID_MANIFEST' 'BOM error code'

        # Oversized result (> 64 KiB) rejected by Write-UpgradeProofGuestResult
        [System.IO.File]::Delete((Join-Path $wsEnc.OutputRoot 'guest-result.json'))
        $threwResult = $false
        try {
            $null = Write-UpgradeProofGuestResult `
                -OutputRoot $wsEnc.OutputRoot `
                -RunId 'run_ok' `
                -BootstrapStatus 'FAILED' `
                -ManifestSha256 $null `
                -ContractSha256 $null `
                -VerifiedFileCount 0 `
                -VerifiedTotalBytes 0 `
                -ErrorCode 'INVALID_MANIFEST' `
                -Message ('x' * 70000)
        } catch {
            $parsed = Parse-UpgradeProofError -Exception $_.Exception
            Assert-Equal $parsed.Code 'OUTPUT_WRITE_FAILED' 'oversized result rejected'
            $threwResult = $true
        }
        Assert-True $threwResult 'oversized result must fail'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $wsEnc.OutputRoot 'guest-result.json'))) 'no partial result written'
    } finally {
        Remove-TreeSafe -Path $wsEnc.Root
    }
}

# --- 34-38. Privacy, no-overwrite, output write failures, output root confinement ---
Invoke-TestCase '34_to_38_privacy_no_overwrite_and_output_confinement' {
    # 35. Error message never leaks host paths, username, or arbitrary manifest values.
    $wsPriv = New-ValidBaselineWorkspace -CaseName 'privacy_secret_dir'
    try {
        $secretToken = '../SECRET_VALUE_SHOULD_NOT_APPEAR'
        $json = "{`"manifest_version`":1,`"run_id`":`"$secretToken`",`"contract_snapshot`":{`"path`":`"contract.snapshot.json`",`"size_bytes`":10,`"sha256`":`"$('a'*64)`"},`"files`":[]}"
        Write-Utf8NoBom -Path (Join-Path $wsPriv.InputRoot 'manifest.json') -Content $json
        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsPriv.InputRoot -OutputRoot $wsPriv.OutputRoot
        Assert-Equal $code 2 'privacy exit code'
        $rawText = [System.IO.File]::ReadAllText((Join-Path $wsPriv.OutputRoot 'guest-result.json'), $script:Utf8NoBom)
        Assert-True (-not $rawText.Contains($secretToken)) 'must not echo invalid run_id'
        Assert-True (-not $rawText.Contains($wsPriv.InputRoot)) 'must not leak host input path'
        if (-not [string]::IsNullOrEmpty($env:USERNAME) -and $env:USERNAME.Length -ge 3) {
            Assert-True (-not $rawText.Contains($env:USERNAME)) 'must not leak username'
        }
    } finally {
        Remove-TreeSafe -Path $wsPriv.Root
    }

    # 36. Existing guest-result.json (regular file, read-only, or directory) is never overwritten.
    $wsNoOver = New-ValidBaselineWorkspace -CaseName 'no_overwrite'
    try {
        $existingOut = Join-Path $wsNoOver.OutputRoot 'guest-result.json'
        Write-Utf8NoBom -Path $existingOut -Content '{"preexisting":true}'
        $attrs = [System.IO.File]::GetAttributes($existingOut)
        [System.IO.File]::SetAttributes($existingOut, ($attrs -bor [System.IO.FileAttributes]::ReadOnly))

        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsNoOver.InputRoot -OutputRoot $wsNoOver.OutputRoot
        Assert-Equal $code 3 'existing guest-result.json returns exit 3'
        Assert-Equal ([System.IO.File]::ReadAllText($existingOut, $script:Utf8NoBom)) '{"preexisting":true}' 'existing output preserved'
    } finally {
        Remove-TreeSafe -Path $wsNoOver.Root
    }

    # 37 & 38. Missing OutputRoot and junction OutputRoot fail with exit 3 and do not escape.
    $wsOutEsc = New-ValidBaselineWorkspace -CaseName 'out_escape'
    $outsideOut = New-TempCaseDir -Name 'outside_output_target'
    try {
        $missingOut = Join-Path $wsOutEsc.Root 'does_not_exist'
        $codeMissing = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsOutEsc.InputRoot -OutputRoot $missingOut
        Assert-Equal $codeMissing 3 'missing OutputRoot returns exit 3'

        $juncOut = Join-Path $wsOutEsc.Root 'junc_output'
        New-NtfsJunction -TargetDir $outsideOut -LinkDir $juncOut
        $codeJunc = Invoke-UpgradeProofGuestBootstrap -InputRoot $wsOutEsc.InputRoot -OutputRoot $juncOut
        Assert-Equal $codeJunc 3 'junction OutputRoot returns exit 3'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outsideOut 'guest-result.json'))) 'junction target must remain untouched'
    } finally {
        Remove-TreeSafe -Path $wsOutEsc.Root
        Remove-TreeSafe -Path $outsideOut
    }
}

# --- 39. Strict non-execution policy (AST + runtime proof) ---
Invoke-TestCase '39_non_execution_policy_ast_and_hostile_contract_steps' {
    $scriptText = [System.IO.File]::ReadAllText($bootstrapScriptPath, $script:Utf8NoBom)
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($scriptText, [ref]$tokens, [ref]$parseErrors)
    Assert-Equal $parseErrors.Count 0 'Start-UpgradeProofGuest.ps1 must have zero PowerShell 5.1 parse errors'

    # Ensure entrypoint defines zero path parameters and pins C:\UpgradeProof\Input and Output.
    Assert-True ($null -eq $ast.ParamBlock) 'entrypoint script must accept no CLI path overrides'
    Assert-True ($scriptText.Contains("C:\UpgradeProof\Input")) 'fixed guest input path'
    Assert-True ($scriptText.Contains("C:\UpgradeProof\Output")) 'fixed guest output path'

    $forbiddenTokens = @(
        'Invoke-Expression', 'Start-Process', 'Invoke-Command', 'Add-Type',
        'Invoke-WebRequest', 'Invoke-RestMethod', 'New-WebServiceProxy',
        'ConvertFrom-Json', 'WindowsSandbox.exe', 'cmd.exe', 'System.Net',
        'ScriptBlock', 'Reflection.Assembly'
    )
    foreach ($bad in $forbiddenTokens) {
        Assert-True (-not $scriptText.Contains($bad)) "Start-UpgradeProofGuest.ps1 must not reference $bad"
    }

    # Runtime proof: hostile contract steps + hostile staged .ps1 script must NOT execute.
    $ws = New-ValidBaselineWorkspace -CaseName 'no_exec_runtime'
    try {
        $pwnedMarker = Join-Path $ws.Root 'pwned.txt'
        $hostileContract = "{`"schema_version`":1,`"steps`":{`"install_previous`":{`"executable`":`"powershell.exe`",`"args`":[`"-Command`",`"Set-Content '$pwnedMarker' 'PWNED'`"]}}}"
        Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'contract.snapshot.json') -Content $hostileContract
        $hostileScript = "Set-Content -Path '$pwnedMarker' -Value 'SCRIPT_EXECUTED'"
        Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'scripts\install-previous.ps1') -Content $hostileScript

        $cBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'contract.snapshot.json'))
        $iBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'artifacts\app-1.0.0.exe'))
        $sBytes = [System.IO.File]::ReadAllBytes((Join-Path $ws.InputRoot 'scripts\install-previous.ps1'))
        $manifestObj = @{
            manifest_version = 1
            run_id = 'run_hostile_inert'
            contract_snapshot = @{ path = 'contract.snapshot.json'; size_bytes = $cBytes.Length; sha256 = (Get-BytesSha256Lower -Bytes $cBytes) }
            files = @(
                @{ path = 'artifacts/app-1.0.0.exe'; kind = 'installer'; size_bytes = $iBytes.Length; sha256 = (Get-BytesSha256Lower -Bytes $iBytes) },
                @{ path = 'scripts/install-previous.ps1'; kind = 'script'; size_bytes = $sBytes.Length; sha256 = (Get-BytesSha256Lower -Bytes $sBytes) }
            )
        }
        Write-Utf8NoBom -Path (Join-Path $ws.InputRoot 'manifest.json') -Content ($manifestObj | ConvertTo-Json -Depth 6)

        $code = Invoke-UpgradeProofGuestBootstrap -InputRoot $ws.InputRoot -OutputRoot $ws.OutputRoot
        Assert-Equal $code 0 'hostile inert input passes verification'
        Assert-True (-not (Test-Path -LiteralPath $pwnedMarker)) 'contract steps and staged scripts must never execute'
    } finally {
        Remove-TreeSafe -Path $ws.Root
    }
}

# --- Subprocess exit-code proof across real powershell.exe ---
Invoke-TestCase '40_subprocess_powershell_exit_codes_0_2_and_3' {
    $wsOk = New-ValidBaselineWorkspace -CaseName 'subproc_ok'
    $wsFail = New-ValidBaselineWorkspace -CaseName 'subproc_fail'
    try {
        $cmdOk = "& { . '$($bootstrapScriptPath.Replace("'", "''"))'; exit (Invoke-UpgradeProofGuestBootstrap -InputRoot '$($wsOk.InputRoot.Replace("'", "''"))' -OutputRoot '$($wsOk.OutputRoot.Replace("'", "''"))') }"
        $null = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $cmdOk
        Assert-Equal $LASTEXITCODE 0 'subprocess exit 0'

        [System.IO.File]::Delete((Join-Path $wsFail.InputRoot 'contract.snapshot.json'))
        $cmdFail = "& { . '$($bootstrapScriptPath.Replace("'", "''"))'; exit (Invoke-UpgradeProofGuestBootstrap -InputRoot '$($wsFail.InputRoot.Replace("'", "''"))' -OutputRoot '$($wsFail.OutputRoot.Replace("'", "''"))') }"
        $null = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $cmdFail
        Assert-Equal $LASTEXITCODE 2 'subprocess exit 2 on verification fail'

        # Re-running against existing guest-result.json must exit 3 without overwriting.
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $null = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $cmdFail 2>&1
            $exit3 = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        Assert-Equal $exit3 3 'subprocess exit 3 on existing output'
    } finally {
        Remove-TreeSafe -Path $wsOk.Root
        Remove-TreeSafe -Path $wsFail.Root
    }
}

Write-Host ("Summary: {0} passed, {1} failed, {2} skipped" -f $script:TestPassCount, $script:TestFailCount, $script:TestSkipCount)
if ($script:TestFailCount -gt 0) {
    exit 1
}
exit 0
