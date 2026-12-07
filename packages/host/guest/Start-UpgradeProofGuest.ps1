#Requires -Version 5.1
<#
.SYNOPSIS
    UpgradeProof UP-026 Secure Windows Sandbox Guest Bootstrap.
.DESCRIPTION
    Verifies staged input manifest integrity, path confinement, reparse-point absence,
    exact byte lengths, streaming SHA-256 digests, and fixed resource bounds inside the
    Windows Sandbox guest, then writes a single bounded guest-result.json file without
    overwriting existing output.

    Security boundary:
    - This bootstrap is strictly an input verifier, never an execution engine.
    - It never executes installers, contract steps, target applications, or arbitrary scripts.
    - Production execution uses only the fixed guest mappings C:\UpgradeProof\Input and
      C:\UpgradeProof\Output.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Fixed guest paths for Windows Sandbox (UP-025 mapped folders).
$script:FIXED_GUEST_INPUT_ROOT = 'C:\UpgradeProof\Input'
$script:FIXED_GUEST_OUTPUT_ROOT = 'C:\UpgradeProof\Output'
$script:MANIFEST_FILE_NAME = 'manifest.json'
$script:CONTRACT_FILE_NAME = 'contract.snapshot.json'
$script:CONTROL_SCRIPT_REL_PATH = 'scripts/Start-UpgradeProofGuest.ps1'
$script:RESULT_FILE_NAME = 'guest-result.json'

# Fixed non-overridable safety limits (UP-026).
$script:EXPECTED_MANIFEST_VERSION = [Int64]1
$script:EXPECTED_RESULT_VERSION = [Int64]1
$script:MAX_MANIFEST_BYTES = [Int64]1048576          # 1 MiB
$script:MAX_PAYLOAD_FILES = 512                     # 512 payload entries
$script:MAX_INDIVIDUAL_FILE_BYTES = [Int64]4294967296  # 4 GiB
$script:MAX_AGGREGATE_PAYLOAD_BYTES = [Int64]8589934592 # 8 GiB
$script:MAX_RELATIVE_PATH_LENGTH = 260
$script:MAX_RESULT_BYTES = 65536                    # 64 KiB
$script:MAX_JSON_DEPTH = 16
$script:MAX_ENUMERATED_ENTRIES = 2048
$script:MAX_ENUM_DEPTH = 64
$script:STREAM_BUFFER_BYTES = 65536                 # 64 KiB
$script:MIN_RUN_ID_LENGTH = 2
$script:MAX_RUN_ID_LENGTH = 64

# Defined process exit codes.
$script:EXIT_READY = 0
$script:EXIT_VERIFICATION_FAILED = 2
$script:EXIT_OUTPUT_WRITE_FAILED = 3
$script:EXIT_INTERNAL_ERROR = 4

$script:ALLOWED_ERROR_CODES = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
@(
    'INVALID_MANIFEST',
    'UNSUPPORTED_MANIFEST_VERSION',
    'INVALID_RUN_ID',
    'INVALID_PATH',
    'DUPLICATE_PATH',
    'MISSING_FILE',
    'UNEXPECTED_FILE',
    'REPARSE_POINT_REJECTED',
    'SIZE_MISMATCH',
    'HASH_MISMATCH',
    'RESOURCE_LIMIT_EXCEEDED',
    'INPUT_READ_FAILED',
    'OUTPUT_WRITE_FAILED'
) | ForEach-Object { $null = $script:ALLOWED_ERROR_CODES.Add($_) }

$script:ALLOWED_PAYLOAD_KINDS = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
@('installer', 'script', 'fixture', 'tool', 'other') | ForEach-Object {
    $null = $script:ALLOWED_PAYLOAD_KINDS.Add($_)
}

$script:WINDOWS_RESERVED_DEVICE_NAMES = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
@(
    'CON', 'PRN', 'AUX', 'NUL',
    'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
    'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
) | ForEach-Object { $null = $script:WINDOWS_RESERVED_DEVICE_NAMES.Add($_) }

$script:WINDOWS_INVALID_PATH_CHARS = @('<', '>', '"', '|', '?', '*')

# Compiled RFC 8259 JSON token regular expressions (zero-backtracking string match).
$script:JSON_WS_REGEX = New-Object System.Text.RegularExpressions.Regex('\G[ \t\r\n]+', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:JSON_STR_REGEX = New-Object System.Text.RegularExpressions.Regex('\G"((?>[^"\\\x00-\x1F]+|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*)"', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:JSON_NUM_REGEX = New-Object System.Text.RegularExpressions.Regex('\G-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:JSON_INT_REGEX = New-Object System.Text.RegularExpressions.Regex('^-?(?:0|[1-9][0-9]*)$', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:SHA256_HEX_REGEX = New-Object System.Text.RegularExpressions.Regex('^[0-9a-fA-F]{64}$', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$script:RUN_ID_REGEX = New-Object System.Text.RegularExpressions.Regex('^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$', [System.Text.RegularExpressions.RegexOptions]::Compiled)

function New-UpgradeProofError {
    param(
        [Parameter(Mandatory = $true)][string]$Code,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Message
    )
    if (-not $script:ALLOWED_ERROR_CODES.Contains($Code)) {
        $Code = 'INPUT_READ_FAILED'
    }
    $cleanMessage = $Message -replace '[\x00-\x1F\x7F]', ' '
    if ($cleanMessage.Length -gt 480) {
        $cleanMessage = $cleanMessage.Substring(0, 480)
    }
    return (New-Object System.InvalidOperationException("UP_ERR|$Code|$cleanMessage"))
}

function Parse-UpgradeProofError {
    param([Parameter(Mandatory = $true)][System.Exception]$Exception)

    $raw = $Exception.Message
    if ($null -ne $raw -and $raw.StartsWith('UP_ERR|', [System.StringComparison]::Ordinal)) {
        $parts = $raw.Split([char[]]@('|'), 3, [System.StringSplitOptions]::None)
        if ($parts.Length -eq 3 -and $script:ALLOWED_ERROR_CODES.Contains($parts[1])) {
            return [pscustomobject]@{
                Code    = $parts[1]
                Message = $parts[2]
            }
        }
    }
    return $null
}

function Test-UpgradeProofRootPathLexical {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path,
        [Parameter(Mandatory = $true)][string]$ErrorCode,
        [Parameter(Mandatory = $true)][string]$RoleLabel
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path is empty.")
    }
    if ($Path.Trim() -ne $Path) {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path has leading or trailing whitespace.")
    }
    foreach ($ch in $Path.ToCharArray()) {
        $codePoint = [int][char]$ch
        if ($codePoint -lt 32 -or $codePoint -eq 127) {
            throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path contains control characters.")
        }
    }
    if ($Path.StartsWith('\\', [System.StringComparison]::Ordinal) -or $Path.StartsWith('//', [System.StringComparison]::Ordinal)) {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path must not use UNC, device, or extended-length syntax.")
    }
    if ($Path.Length -lt 4 -or -not (($Path[0] -ge 'A' -and $Path[0] -le 'Z') -or ($Path[0] -ge 'a' -and $Path[0] -le 'z')) -or $Path[1] -ne ':' -or ($Path[2] -ne '\' -and $Path[2] -ne '/')) {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path must be an absolute local drive path.")
    }

    $full = $null
    try {
        $full = [System.IO.Path]::GetFullPath($Path)
    } catch {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path could not be normalized.")
    }

    if ($full.StartsWith('\\', [System.StringComparison]::Ordinal) -or $full.StartsWith('//', [System.StringComparison]::Ordinal)) {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path must be a local filesystem directory.")
    }
    if ($full.Length -lt 4 -or -not (($full[0] -ge 'A' -and $full[0] -le 'Z') -or ($full[0] -ge 'a' -and $full[0] -le 'z')) -or $full[1] -ne ':' -or $full[2] -ne '\') {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path must be a non-root local drive directory.")
    }

    $trimmed = $full.TrimEnd('\', '/')
    if ($trimmed.Length -le 2) {
        throw (New-UpgradeProofError -Code $ErrorCode -Message "$RoleLabel root path must not be a drive root.")
    }
    return $trimmed
}

function Assert-UpgradeProofDirectorySafe {
    param(
        [Parameter(Mandatory = $true)][string]$DirectoryPath,
        [Parameter(Mandatory = $true)][string]$RoleLabel,
        [Parameter(Mandatory = $true)][string]$MissingOrIoErrorCode,
        [Parameter(Mandatory = $true)][string]$ReparseErrorCode
    )

    $attrs = $null
    try {
        $attrs = [System.IO.File]::GetAttributes($DirectoryPath)
    } catch [System.IO.FileNotFoundException] {
        throw (New-UpgradeProofError -Code $MissingOrIoErrorCode -Message "$RoleLabel directory does not exist.")
    } catch [System.IO.DirectoryNotFoundException] {
        throw (New-UpgradeProofError -Code $MissingOrIoErrorCode -Message "$RoleLabel directory does not exist.")
    } catch {
        throw (New-UpgradeProofError -Code $MissingOrIoErrorCode -Message "$RoleLabel directory is not accessible.")
    }

    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw (New-UpgradeProofError -Code $ReparseErrorCode -Message "$RoleLabel directory is a symlink, junction, or reparse point.")
    }
    if (($attrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
        throw (New-UpgradeProofError -Code $MissingOrIoErrorCode -Message "$RoleLabel path is not a directory.")
    }
}

function Test-UpgradeProofRunId {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$RunId)

    if ([string]::IsNullOrWhiteSpace($RunId) -or $RunId.Trim() -ne $RunId) {
        throw (New-UpgradeProofError -Code 'INVALID_RUN_ID' -Message 'Manifest run_id is invalid or contains whitespace.')
    }
    if ($RunId.Length -lt $script:MIN_RUN_ID_LENGTH -or $RunId.Length -gt $script:MAX_RUN_ID_LENGTH) {
        throw (New-UpgradeProofError -Code 'INVALID_RUN_ID' -Message 'Manifest run_id length is outside allowed bounds.')
    }
    if (-not $script:RUN_ID_REGEX.IsMatch($RunId)) {
        throw (New-UpgradeProofError -Code 'INVALID_RUN_ID' -Message 'Manifest run_id contains disallowed characters.')
    }
    if ($RunId.Contains('..') -or $RunId.EndsWith('.', [System.StringComparison]::Ordinal)) {
        throw (New-UpgradeProofError -Code 'INVALID_RUN_ID' -Message 'Manifest run_id contains traversal syntax or a trailing dot.')
    }
    $stem = ($RunId -split '\.', 2)[0]
    if ($script:WINDOWS_RESERVED_DEVICE_NAMES.Contains($stem)) {
        throw (New-UpgradeProofError -Code 'INVALID_RUN_ID' -Message 'Manifest run_id uses a reserved Windows device name.')
    }
}

function Test-UpgradeProofRelativePath {
    param([AllowNull()][object]$RawPath)

    if ($null -eq $RawPath -or -not ($RawPath -is [string])) {
        throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path must be a non-empty string.')
    }
    [string]$raw = $RawPath
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path must not be empty or whitespace-only.')
    }
    if ($raw.Length -gt $script:MAX_RELATIVE_PATH_LENGTH) {
        throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path exceeds the 260-character limit.')
    }
    if ($raw.Trim() -ne $raw) {
        throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path must not contain leading or trailing whitespace.')
    }
    foreach ($ch in $raw.ToCharArray()) {
        $cp = [int][char]$ch
        if ($cp -lt 32 -or $cp -eq 127) {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path contains control characters.')
        }
        if ($script:WINDOWS_INVALID_PATH_CHARS -contains $ch) {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path contains disallowed Windows path characters.')
        }
    }
    if ($raw.StartsWith('/', [System.StringComparison]::Ordinal) -or $raw.StartsWith('\', [System.StringComparison]::Ordinal)) {
        throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Absolute, root-relative, UNC, and NT device paths are forbidden.')
    }
    if ($raw.Contains(':')) {
        throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Drive prefixes and alternate data stream syntax are forbidden.')
    }

    $segments = $raw.Split(@('/', '\'))
    $cleanSegments = New-Object 'System.Collections.Generic.List[string]'
    foreach ($seg in $segments) {
        if ($seg.Length -eq 0) {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path contains empty segments or trailing separators.')
        }
        if ($seg -eq '.' -or $seg -eq '..') {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path contains unsafe traversal segments.')
        }
        $lastChar = $seg[$seg.Length - 1]
        if ([char]::IsWhiteSpace($lastChar) -or $lastChar -eq '.') {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path segments must not end with whitespace or a dot.')
        }
        $stem = ($seg -split '\.', 2)[0]
        if ($script:WINDOWS_RESERVED_DEVICE_NAMES.Contains($stem)) {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Manifest file path uses a reserved Windows device name.')
        }
        $cleanSegments.Add($seg)
    }

    return [pscustomobject]@{
        NormalizedPosix = ($cleanSegments.ToArray() -join '/')
        Segments        = $cleanSegments.ToArray()
    }
}

function Unescape-UpgradeProofJsonString {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$EscapedBody)

    if (-not $EscapedBody.Contains('\')) {
        return $EscapedBody
    }

    $sb = New-Object System.Text.StringBuilder($EscapedBody.Length)
    $i = 0
    $len = $EscapedBody.Length
    while ($i -lt $len) {
        $ch = $EscapedBody[$i]
        if ($ch -ne '\') {
            $null = $sb.Append($ch)
            $i++
            continue
        }

        if ($i + 1 -ge $len) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains an incomplete escape sequence.')
        }
        $esc = $EscapedBody[$i + 1]
        switch ($esc) {
            '"' { $null = $sb.Append('"'); $i += 2 }
            '\' { $null = $sb.Append('\'); $i += 2 }
            '/' { $null = $sb.Append('/'); $i += 2 }
            'b' { $null = $sb.Append([char]8); $i += 2 }
            'f' { $null = $sb.Append([char]12); $i += 2 }
            'n' { $null = $sb.Append([char]10); $i += 2 }
            'r' { $null = $sb.Append([char]13); $i += 2 }
            't' { $null = $sb.Append([char]9); $i += 2 }
            'u' {
                if ($i + 5 -ge $len) {
                    throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains a truncated Unicode escape.')
                }
                $hex = $EscapedBody.Substring($i + 2, 4)
                $codeUnit = 0
                if (-not [int]::TryParse($hex, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$codeUnit)) {
                    throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains an invalid Unicode escape.')
                }
                if ($codeUnit -ge 0xD800 -and $codeUnit -le 0xDBFF) {
                    if ($i + 11 -ge $len -or $EscapedBody[$i + 6] -ne '\' -or $EscapedBody[$i + 7] -ne 'u') {
                        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains an unpaired high UTF-16 surrogate.')
                    }
                    $lowHex = $EscapedBody.Substring($i + 8, 4)
                    $lowUnit = 0
                    if (-not [int]::TryParse($lowHex, [System.Globalization.NumberStyles]::HexNumber, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$lowUnit) -or $lowUnit -lt 0xDC00 -or $lowUnit -gt 0xDFFF) {
                        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains an invalid UTF-16 surrogate pair.')
                    }
                    $null = $sb.Append([char]$codeUnit)
                    $null = $sb.Append([char]$lowUnit)
                    $i += 12
                } elseif ($codeUnit -ge 0xDC00 -and $codeUnit -le 0xDFFF) {
                    throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains an unpaired low UTF-16 surrogate.')
                } else {
                    $null = $sb.Append([char]$codeUnit)
                    $i += 6
                }
            }
            default {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string contains an unsupported escape sequence.')
            }
        }
    }

    return $sb.ToString()
}

function Skip-UpgradeProofJsonWhitespace {
    param([Parameter(Mandatory = $true)][hashtable]$State)

    if ($State.Pos -lt $State.Len) {
        $m = $script:JSON_WS_REGEX.Match($State.Text, $State.Pos)
        if ($m.Success) {
            $State.Pos += $m.Length
        }
    }
}

function Read-UpgradeProofJsonValue {
    param(
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][int]$Depth
    )

    if ($Depth -gt $script:MAX_JSON_DEPTH) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON exceeds maximum nesting depth.')
    }

    Skip-UpgradeProofJsonWhitespace -State $State
    if ($State.Pos -ge $State.Len) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON ended unexpectedly.')
    }

    $ch = $State.Text[$State.Pos]
    if ($ch -eq '{') {
        $State.Pos++
        Skip-UpgradeProofJsonWhitespace -State $State
        $dict = New-Object 'System.Collections.Generic.Dictionary[string, object]' ([System.StringComparer]::Ordinal)

        if ($State.Pos -lt $State.Len -and $State.Text[$State.Pos] -eq '}') {
            $State.Pos++
            return [pscustomobject]@{ Type = 'Object'; Value = $dict }
        }

        while ($true) {
            Skip-UpgradeProofJsonWhitespace -State $State
            if ($State.Pos -ge $State.Len -or $State.Text[$State.Pos] -ne '"') {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON object key must be a string.')
            }
            $keyMatch = $script:JSON_STR_REGEX.Match($State.Text, $State.Pos)
            if (-not $keyMatch.Success) {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON object key is malformed.')
            }
            $State.Pos += $keyMatch.Length
            $key = Unescape-UpgradeProofJsonString -EscapedBody $keyMatch.Groups[1].Value

            if ($dict.ContainsKey($key)) {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON contains duplicate object keys.')
            }

            Skip-UpgradeProofJsonWhitespace -State $State
            if ($State.Pos -ge $State.Len -or $State.Text[$State.Pos] -ne ':') {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON object is missing a colon separator.')
            }
            $State.Pos++

            $val = Read-UpgradeProofJsonValue -State $State -Depth ($Depth + 1)
            $dict.Add($key, $val)

            Skip-UpgradeProofJsonWhitespace -State $State
            if ($State.Pos -ge $State.Len) {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON object is unterminated.')
            }
            $sep = $State.Text[$State.Pos]
            if ($sep -eq '}') {
                $State.Pos++
                return [pscustomobject]@{ Type = 'Object'; Value = $dict }
            }
            if ($sep -ne ',') {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON object has an unexpected separator.')
            }
            $State.Pos++
        }
    }

    if ($ch -eq '[') {
        $State.Pos++
        Skip-UpgradeProofJsonWhitespace -State $State
        $list = New-Object 'System.Collections.Generic.List[object]'

        if ($State.Pos -lt $State.Len -and $State.Text[$State.Pos] -eq ']') {
            $State.Pos++
            return [pscustomobject]@{ Type = 'Array'; Value = $list }
        }

        while ($true) {
            $elem = Read-UpgradeProofJsonValue -State $State -Depth ($Depth + 1)
            $list.Add($elem)

            Skip-UpgradeProofJsonWhitespace -State $State
            if ($State.Pos -ge $State.Len) {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON array is unterminated.')
            }
            $sep = $State.Text[$State.Pos]
            if ($sep -eq ']') {
                $State.Pos++
                return [pscustomobject]@{ Type = 'Array'; Value = $list }
            }
            if ($sep -ne ',') {
                throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON array has an unexpected separator.')
            }
            $State.Pos++
        }
    }

    if ($ch -eq '"') {
        $strMatch = $script:JSON_STR_REGEX.Match($State.Text, $State.Pos)
        if (-not $strMatch.Success) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON string is malformed.')
        }
        $State.Pos += $strMatch.Length
        $decoded = Unescape-UpgradeProofJsonString -EscapedBody $strMatch.Groups[1].Value
        return [pscustomobject]@{ Type = 'String'; Value = $decoded }
    }

    if ($ch -eq 't' -and $State.Pos + 4 -le $State.Len -and $State.Text.Substring($State.Pos, 4) -ceq 'true') {
        $State.Pos += 4
        return [pscustomobject]@{ Type = 'Boolean'; Value = $true }
    }
    if ($ch -eq 'f' -and $State.Pos + 5 -le $State.Len -and $State.Text.Substring($State.Pos, 5) -ceq 'false') {
        $State.Pos += 5
        return [pscustomobject]@{ Type = 'Boolean'; Value = $false }
    }
    if ($ch -eq 'n' -and $State.Pos + 4 -le $State.Len -and $State.Text.Substring($State.Pos, 4) -ceq 'null') {
        $State.Pos += 4
        return [pscustomobject]@{ Type = 'Null'; Value = $null }
    }

    if ($ch -eq '-' -or ($ch -ge '0' -and $ch -le '9')) {
        $numMatch = $script:JSON_NUM_REGEX.Match($State.Text, $State.Pos)
        if (-not $numMatch.Success) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON number is malformed.')
        }
        $State.Pos += $numMatch.Length
        $rawNum = $numMatch.Value
        if ($script:JSON_INT_REGEX.IsMatch($rawNum)) {
            [Int64]$parsedInt = 0
            if ([Int64]::TryParse($rawNum, [System.Globalization.NumberStyles]::AllowLeadingSign, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedInt)) {
                return [pscustomobject]@{ Type = 'Integer'; Value = $parsedInt }
            }
        }
        return [pscustomobject]@{ Type = 'Number'; Value = $rawNum }
    }

    throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Manifest JSON contains an unexpected token.')
}

function ConvertFrom-UpgradeProofStrictJson {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes = @()
    )

    if ($Bytes.Length -eq 0) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Input manifest file is empty.')
    }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Input manifest must use UTF-8 without BOM.')
    }
    if ($Bytes.Length -ge 2 -and (($Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) -or ($Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF))) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Input manifest must use UTF-8 encoding.')
    }

    $utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)
    $text = $null
    try {
        $text = $utf8Strict.GetString($Bytes)
    } catch {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Input manifest contains invalid UTF-8 bytes.')
    }

    $state = @{
        Text = $text
        Pos  = 0
        Len  = $text.Length
    }

    $root = Read-UpgradeProofJsonValue -State $state -Depth 0
    Skip-UpgradeProofJsonWhitespace -State $state
    if ($state.Pos -ne $state.Len) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'Input manifest contains trailing content after JSON root.')
    }

    return $root
}

function Assert-JsonObjectExactKeys {
    param(
        [Parameter(Mandatory = $true)][pscustomobject]$Node,
        [Parameter(Mandatory = $true)][string[]]$RequiredKeys,
        [Parameter(Mandatory = $true)][string]$Label
    )

    if ($Node.Type -ne 'Object') {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message "$Label must be a JSON object.")
    }
    $dict = $Node.Value
    foreach ($req in $RequiredKeys) {
        if (-not $dict.ContainsKey($req)) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message "$Label is missing required fields.")
        }
    }
    foreach ($key in $dict.Keys) {
        if ($RequiredKeys -cnotcontains $key) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message "$Label contains unsupported properties.")
        }
    }
    return $dict
}

function Get-JsonRequiredString {
    param(
        [Parameter(Mandatory = $true)][System.Collections.Generic.Dictionary[string, object]]$Dict,
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $node = $Dict[$Key]
    if ($node.Type -ne 'String') {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message "$Label.$Key must be a JSON string.")
    }
    return [string]$node.Value
}

function Get-JsonRequiredInt64 {
    param(
        [Parameter(Mandatory = $true)][System.Collections.Generic.Dictionary[string, object]]$Dict,
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $node = $Dict[$Key]
    if ($node.Type -ne 'Integer') {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message "$Label.$Key must be an exact JSON integer.")
    }
    return [Int64]$node.Value
}

function Test-UpgradeProofManifest {
    param([Parameter(Mandatory = $true)][pscustomobject]$RootNode)

    $rootDict = Assert-JsonObjectExactKeys -Node $RootNode -RequiredKeys @('manifest_version', 'run_id', 'contract_snapshot', 'files') -Label 'manifest'

    $manifestVersion = Get-JsonRequiredInt64 -Dict $rootDict -Key 'manifest_version' -Label 'manifest'
    if ($manifestVersion -ne $script:EXPECTED_MANIFEST_VERSION) {
        throw (New-UpgradeProofError -Code 'UNSUPPORTED_MANIFEST_VERSION' -Message 'Manifest version is not supported by this bootstrap.')
    }

    $runId = Get-JsonRequiredString -Dict $rootDict -Key 'run_id' -Label 'manifest'
    Test-UpgradeProofRunId -RunId $runId

    $contractNode = $rootDict['contract_snapshot']
    $contractDict = Assert-JsonObjectExactKeys -Node $contractNode -RequiredKeys @('path', 'size_bytes', 'sha256') -Label 'contract_snapshot'
    $contractRawPath = Get-JsonRequiredString -Dict $contractDict -Key 'path' -Label 'contract_snapshot'
    $contractSafePath = Test-UpgradeProofRelativePath -RawPath $contractRawPath
    if ($contractSafePath.NormalizedPosix -cne $script:CONTRACT_FILE_NAME) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'contract_snapshot.path must equal contract.snapshot.json.')
    }

    $contractSize = Get-JsonRequiredInt64 -Dict $contractDict -Key 'size_bytes' -Label 'contract_snapshot'
    if ($contractSize -lt 1) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'contract_snapshot.size_bytes must be at least 1 byte.')
    }
    if ($contractSize -gt $script:MAX_INDIVIDUAL_FILE_BYTES) {
        throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'contract_snapshot.size_bytes exceeds the 4 GiB individual file limit.')
    }

    $contractSha = Get-JsonRequiredString -Dict $contractDict -Key 'sha256' -Label 'contract_snapshot'
    if (-not $script:SHA256_HEX_REGEX.IsMatch($contractSha)) {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'contract_snapshot.sha256 must be a 64-character hexadecimal digest.')
    }

    $filesNode = $rootDict['files']
    if ($filesNode.Type -ne 'Array') {
        throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'manifest.files must be a JSON array.')
    }
    $filesList = $filesNode.Value
    if ($filesList.Count -gt $script:MAX_PAYLOAD_FILES) {
        throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'manifest.files exceeds the 512-entry maximum limit.')
    }

    $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $null = $seenPaths.Add($script:CONTRACT_FILE_NAME)

    [Int64]$totalDeclaredBytes = $contractSize
    $validatedFiles = New-Object 'System.Collections.Generic.List[object]'

    foreach ($entryNode in $filesList) {
        $entryDict = Assert-JsonObjectExactKeys -Node $entryNode -RequiredKeys @('path', 'kind', 'size_bytes', 'sha256') -Label 'files[]'
        $rawPath = Get-JsonRequiredString -Dict $entryDict -Key 'path' -Label 'files[]'
        $safePath = Test-UpgradeProofRelativePath -RawPath $rawPath
        $normPosix = $safePath.NormalizedPosix

        if ($normPosix -ieq $script:MANIFEST_FILE_NAME -or $normPosix -ieq $script:CONTROL_SCRIPT_REL_PATH) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'manifest.files must not list manifest.json or the bootstrap control script.')
        }
        if (-not $seenPaths.Add($normPosix)) {
            throw (New-UpgradeProofError -Code 'DUPLICATE_PATH' -Message 'manifest.files contains duplicate or case-colliding relative paths.')
        }

        $kind = Get-JsonRequiredString -Dict $entryDict -Key 'kind' -Label 'files[]'
        if (-not $script:ALLOWED_PAYLOAD_KINDS.Contains($kind)) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'manifest.files entry has an unsupported kind value.')
        }

        $sizeBytes = Get-JsonRequiredInt64 -Dict $entryDict -Key 'size_bytes' -Label 'files[]'
        if ($sizeBytes -lt 0) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'manifest.files entry size_bytes must be non-negative.')
        }
        if ($sizeBytes -gt $script:MAX_INDIVIDUAL_FILE_BYTES) {
            throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'A staged payload entry exceeds the 4 GiB individual file size limit.')
        }

        if ($totalDeclaredBytes -gt ($script:MAX_AGGREGATE_PAYLOAD_BYTES - $sizeBytes)) {
            throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Aggregate staged payload size exceeds the 8 GiB limit.')
        }
        $totalDeclaredBytes += $sizeBytes

        $sha = Get-JsonRequiredString -Dict $entryDict -Key 'sha256' -Label 'files[]'
        if (-not $script:SHA256_HEX_REGEX.IsMatch($sha)) {
            throw (New-UpgradeProofError -Code 'INVALID_MANIFEST' -Message 'manifest.files entry sha256 must be a 64-character hexadecimal digest.')
        }

        $validatedFiles.Add([pscustomobject]@{
            NormalizedPosix = $normPosix
            Segments        = $safePath.Segments
            Kind            = $kind
            SizeBytes       = $sizeBytes
            Sha256Lower     = $sha.ToLowerInvariant()
        })
    }

    return [pscustomobject]@{
        RunId            = $runId
        ContractSnapshot = [pscustomobject]@{
            NormalizedPosix = $contractSafePath.NormalizedPosix
            Segments        = $contractSafePath.Segments
            SizeBytes       = $contractSize
            Sha256Lower     = $contractSha.ToLowerInvariant()
        }
        Files            = $validatedFiles.ToArray()
    }
}

function Resolve-UpgradeProofConfinedInputFile {
    param(
        [Parameter(Mandatory = $true)][string]$CanonInputRoot,
        [Parameter(Mandatory = $true)][string[]]$Segments,
        [Parameter(Mandatory = $false)][string]$MissingCode = 'MISSING_FILE'
    )

    Assert-UpgradeProofDirectorySafe -DirectoryPath $CanonInputRoot -RoleLabel 'Input' -MissingOrIoErrorCode 'INPUT_READ_FAILED' -ReparseErrorCode 'REPARSE_POINT_REJECTED'

    $rootWithSep = $CanonInputRoot + '\'
    $current = $CanonInputRoot
    for ($i = 0; $i -lt $Segments.Length; $i++) {
        $seg = $Segments[$i]
        $current = [System.IO.Path]::Combine($current, $seg)
        $fullCurrent = [System.IO.Path]::GetFullPath($current)
        if (-not $fullCurrent.StartsWith($rootWithSep, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Resolved input path escaped the fixed input root.')
        }

        $attrs = $null
        try {
            $attrs = [System.IO.File]::GetAttributes($fullCurrent)
        } catch [System.IO.FileNotFoundException] {
            throw (New-UpgradeProofError -Code $MissingCode -Message 'Required staged input file is missing.')
        } catch [System.IO.DirectoryNotFoundException] {
            throw (New-UpgradeProofError -Code $MissingCode -Message 'Required staged input file is missing.')
        } catch {
            throw (New-UpgradeProofError -Code 'INPUT_READ_FAILED' -Message 'Failed to inspect staged input path attributes.')
        }

        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw (New-UpgradeProofError -Code 'REPARSE_POINT_REJECTED' -Message 'Symlink, NTFS junction, or reparse point rejected under input root.')
        }

        $isDir = ($attrs -band [System.IO.FileAttributes]::Directory) -ne 0
        if ($i -lt ($Segments.Length - 1)) {
            if (-not $isDir) {
                throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Cannot traverse through a non-directory path component.')
            }
        } else {
            if ($isDir) {
                throw (New-UpgradeProofError -Code $MissingCode -Message 'Expected regular file path resolved to a directory.')
            }
        }
    }

    return $current
}

function Read-UpgradeProofBoundedManifestBytes {
    param([Parameter(Mandatory = $true)][string]$ManifestPath)

    $stream = $null
    $sha = $null
    $ms = $null
    try {
        $info = New-Object System.IO.FileInfo($ManifestPath)
        $manifestLen = $info.Length
        if ($manifestLen -gt $script:MAX_MANIFEST_BYTES) {
            throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Input manifest exceeds the 1 MiB size limit.')
        }

        $stream = New-Object System.IO.FileStream(
            $ManifestPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read,
            $script:STREAM_BUFFER_BYTES
        )
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $ms = New-Object System.IO.MemoryStream([int][Math]::Min($manifestLen, $script:MAX_MANIFEST_BYTES))
        $buffer = New-Object byte[] $script:STREAM_BUFFER_BYTES
        [Int64]$totalRead = 0

        while (($readCount = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $totalRead += $readCount
            if ($totalRead -gt $script:MAX_MANIFEST_BYTES) {
                throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Input manifest exceeds the 1 MiB size limit.')
            }
            $ms.Write($buffer, 0, $readCount)
            $null = $sha.TransformBlock($buffer, 0, $readCount, $null, 0)
        }
        $null = $sha.TransformFinalBlock($buffer, 0, 0)
        $hashHex = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()

        return [pscustomobject]@{
            Bytes       = $ms.ToArray()
            Sha256Lower = $hashHex
        }
    } catch {
        $parsed = Parse-UpgradeProofError -Exception $_.Exception
        if ($null -ne $parsed) {
            throw
        }
        throw (New-UpgradeProofError -Code 'INPUT_READ_FAILED' -Message 'Failed to read staged input manifest.')
    } finally {
        if ($null -ne $ms) { $ms.Dispose() }
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-UpgradeProofStreamFileDigest {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][Int64]$ExpectedSizeBytes,
        [Parameter(Mandatory = $true)][Int64]$MaxAllowedBytes
    )

    $info = $null
    try {
        $info = New-Object System.IO.FileInfo($FilePath)
        $actualLen = $info.Length
    } catch {
        throw (New-UpgradeProofError -Code 'INPUT_READ_FAILED' -Message 'Failed to query staged file length.')
    }

    if ($actualLen -gt $MaxAllowedBytes) {
        throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Staged file exceeds allowed byte size limits.')
    }
    if ($actualLen -ne $ExpectedSizeBytes) {
        throw (New-UpgradeProofError -Code 'SIZE_MISMATCH' -Message 'Staged file size does not match manifest size_bytes.')
    }

    $stream = $null
    $sha = $null
    try {
        $stream = New-Object System.IO.FileStream(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read,
            $script:STREAM_BUFFER_BYTES
        )
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $buffer = New-Object byte[] $script:STREAM_BUFFER_BYTES
        [Int64]$streamedBytes = 0

        while (($readCount = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $streamedBytes += $readCount
            if ($streamedBytes -gt $MaxAllowedBytes) {
                throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Staged file exceeded allowed byte size limits while streaming.')
            }
            $null = $sha.TransformBlock($buffer, 0, $readCount, $null, 0)
        }
        $null = $sha.TransformFinalBlock($buffer, 0, 0)

        if ($streamedBytes -ne $ExpectedSizeBytes) {
            throw (New-UpgradeProofError -Code 'SIZE_MISMATCH' -Message 'Streamed byte count does not match manifest size_bytes.')
        }

        $hashHex = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
        return [pscustomobject]@{
            SizeBytes   = $streamedBytes
            Sha256Lower = $hashHex
        }
    } catch {
        $parsed = Parse-UpgradeProofError -Exception $_.Exception
        if ($null -ne $parsed) {
            throw
        }
        throw (New-UpgradeProofError -Code 'INPUT_READ_FAILED' -Message 'Failed to stream staged input file.')
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Assert-UpgradeProofNoUnexpectedFiles {
    param(
        [Parameter(Mandatory = $true)][string]$CanonInputRoot,
        [Parameter(Mandatory = $true)][System.Collections.Generic.HashSet[string]]$ExpectedRelativePaths
    )

    Assert-UpgradeProofDirectorySafe -DirectoryPath $CanonInputRoot -RoleLabel 'Input' -MissingOrIoErrorCode 'INPUT_READ_FAILED' -ReparseErrorCode 'REPARSE_POINT_REJECTED'

    $seenFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $seenDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $stack.Push([pscustomobject]@{
        DirPath   = $CanonInputRoot
        RelPrefix = ''
        Depth     = 0
    })

    $visitedCount = 0
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ($node.Depth -gt $script:MAX_ENUM_DEPTH) {
            throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Staged input directory nesting exceeded maximum safe depth.')
        }

        Assert-UpgradeProofDirectorySafe -DirectoryPath $node.DirPath -RoleLabel 'Input subdirectory' -MissingOrIoErrorCode 'INPUT_READ_FAILED' -ReparseErrorCode 'REPARSE_POINT_REJECTED'

        $entries = $null
        try {
            $dirInfo = New-Object System.IO.DirectoryInfo($node.DirPath)
            $entries = $dirInfo.GetFileSystemInfos()
        } catch {
            throw (New-UpgradeProofError -Code 'INPUT_READ_FAILED' -Message 'Failed to enumerate staged input directory.')
        }

        foreach ($entry in $entries) {
            $visitedCount++
            if ($visitedCount -gt $script:MAX_ENUMERATED_ENTRIES) {
                throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Staged input directory exceeded maximum enumerated entry bound.')
            }

            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw (New-UpgradeProofError -Code 'REPARSE_POINT_REJECTED' -Message 'Symlink, NTFS junction, or reparse point rejected during input enumeration.')
            }

            $rel = if ($node.RelPrefix -eq '') { $entry.Name } else { "$($node.RelPrefix)/$($entry.Name)" }
            $safeRel = Test-UpgradeProofRelativePath -RawPath $rel
            $normRel = $safeRel.NormalizedPosix

            $isDir = ($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0
            if ($isDir) {
                if ($normRel -ieq $script:MANIFEST_FILE_NAME -or $normRel -ieq $script:CONTRACT_FILE_NAME -or $normRel -ieq $script:CONTROL_SCRIPT_REL_PATH) {
                    throw (New-UpgradeProofError -Code 'INVALID_PATH' -Message 'Reserved control file path resolved to a directory.')
                }
                if (-not $seenDirs.Add($normRel)) {
                    throw (New-UpgradeProofError -Code 'DUPLICATE_PATH' -Message 'Case-colliding directory entries detected under input root.')
                }
                $stack.Push([pscustomobject]@{
                    DirPath   = $entry.FullName
                    RelPrefix = $normRel
                    Depth     = ($node.Depth + 1)
                })
            } else {
                if (-not $seenFiles.Add($normRel)) {
                    throw (New-UpgradeProofError -Code 'DUPLICATE_PATH' -Message 'Case-colliding file entries detected under input root.')
                }
                if ($normRel -ieq $script:CONTROL_SCRIPT_REL_PATH) {
                    continue
                }
                if (-not $ExpectedRelativePaths.Contains($normRel)) {
                    throw (New-UpgradeProofError -Code 'UNEXPECTED_FILE' -Message 'Staged input root contains an unlisted file.')
                }
            }
        }
    }
}

function ConvertTo-UpgradeProofJsonStringLiteral {
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) {
        return 'null'
    }
    [string]$str = [string]$Value

    $sb = New-Object System.Text.StringBuilder($str.Length + 8)
    $null = $sb.Append('"')
    foreach ($ch in $str.ToCharArray()) {
        $cp = [int][char]$ch
        switch ($cp) {
            34 { $null = $sb.Append('\"') }
            92 { $null = $sb.Append('\\') }
            8  { $null = $sb.Append('\b') }
            12 { $null = $sb.Append('\f') }
            10 { $null = $sb.Append('\n') }
            13 { $null = $sb.Append('\r') }
            9  { $null = $sb.Append('\t') }
            default {
                if ($cp -lt 32 -or $cp -eq 127) {
                    $null = $sb.AppendFormat([System.Globalization.CultureInfo]::InvariantCulture, '\u{0:x4}', $cp)
                } else {
                    $null = $sb.Append($ch)
                }
            }
        }
    }
    $null = $sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-UpgradeProofResultJson {
    param(
        [AllowNull()][object]$RunId,
        [Parameter(Mandatory = $true)][string]$BootstrapStatus,
        [AllowNull()][object]$ManifestSha256,
        [AllowNull()][object]$ContractSha256,
        [Parameter(Mandatory = $true)][int]$VerifiedFileCount,
        [Parameter(Mandatory = $true)][Int64]$VerifiedTotalBytes,
        [AllowNull()][object]$ErrorCode,
        [Parameter(Mandatory = $true)][string]$Message,
        [Parameter(Mandatory = $true)][string]$CompletedAtUtc
    )

    $lines = @(
        '{',
        ("  `"result_version`": {0}," -f $script:EXPECTED_RESULT_VERSION),
        ("  `"run_id`": {0}," -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $RunId)),
        ("  `"bootstrap_status`": {0}," -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $BootstrapStatus)),
        ("  `"manifest_sha256`": {0}," -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $ManifestSha256)),
        ("  `"contract_sha256`": {0}," -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $ContractSha256)),
        ("  `"verified_file_count`": {0}," -f $VerifiedFileCount),
        ("  `"verified_total_bytes`": {0}," -f $VerifiedTotalBytes),
        ("  `"error_code`": {0}," -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $ErrorCode)),
        ("  `"message`": {0}," -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $Message)),
        ("  `"completed_at_utc`": {0}" -f (ConvertTo-UpgradeProofJsonStringLiteral -Value $CompletedAtUtc)),
        '}'
    )
    return (($lines -join "`n") + "`n")
}

function Write-UpgradeProofGuestResult {
    param(
        [Parameter(Mandatory = $true)][string]$OutputRoot,
        [AllowNull()][object]$RunId,
        [Parameter(Mandatory = $true)][string]$BootstrapStatus,
        [AllowNull()][object]$ManifestSha256,
        [AllowNull()][object]$ContractSha256,
        [Parameter(Mandatory = $true)][int]$VerifiedFileCount,
        [Parameter(Mandatory = $true)][Int64]$VerifiedTotalBytes,
        [AllowNull()][object]$ErrorCode,
        [Parameter(Mandatory = $true)][string]$Message
    )

    $canonOutputRoot = Test-UpgradeProofRootPathLexical -Path $OutputRoot -ErrorCode 'OUTPUT_WRITE_FAILED' -RoleLabel 'Output'
    Assert-UpgradeProofDirectorySafe -DirectoryPath $canonOutputRoot -RoleLabel 'Output' -MissingOrIoErrorCode 'OUTPUT_WRITE_FAILED' -ReparseErrorCode 'OUTPUT_WRITE_FAILED'

    $completedAtUtc = [System.DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $jsonText = ConvertTo-UpgradeProofResultJson `
        -RunId $RunId `
        -BootstrapStatus $BootstrapStatus `
        -ManifestSha256 $ManifestSha256 `
        -ContractSha256 $ContractSha256 `
        -VerifiedFileCount $VerifiedFileCount `
        -VerifiedTotalBytes $VerifiedTotalBytes `
        -ErrorCode $ErrorCode `
        -Message $Message `
        -CompletedAtUtc $completedAtUtc

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false, $true)
    $jsonBytes = $utf8NoBom.GetBytes($jsonText)
    if ($jsonBytes.Length -gt $script:MAX_RESULT_BYTES) {
        throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Serialized guest result exceeded the 64 KiB bound.')
    }

    $destPath = [System.IO.Path]::Combine($canonOutputRoot, $script:RESULT_FILE_NAME)
    $fullDest = [System.IO.Path]::GetFullPath($destPath)
    if (-not $fullDest.StartsWith(($canonOutputRoot + '\'), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Guest result destination escaped output root.')
    }

    $destExists = $true
    try {
        $null = [System.IO.File]::GetAttributes($fullDest)
    } catch [System.IO.FileNotFoundException] {
        $destExists = $false
    } catch [System.IO.DirectoryNotFoundException] {
        $destExists = $false
    } catch {
        throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Failed to inspect guest-result.json destination.')
    }
    if ($destExists) {
        throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Destination guest-result.json already exists and will never be overwritten.')
    }

    $tempName = ".guest-result.tmp.$PID.$([System.Guid]::NewGuid().ToString('N')).json"
    $tempPath = [System.IO.Path]::Combine($canonOutputRoot, $tempName)
    $fullTemp = [System.IO.Path]::GetFullPath($tempPath)
    if (-not $fullTemp.StartsWith(($canonOutputRoot + '\'), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Temporary guest result path escaped output root.')
    }

    $tempCreated = $false
    $stream = $null
    try {
        $stream = New-Object System.IO.FileStream(
            $fullTemp,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        $tempCreated = $true
        $stream.Write($jsonBytes, 0, $jsonBytes.Length)
        $stream.Flush($true)
        $stream.Dispose()
        $stream = $null

        Assert-UpgradeProofDirectorySafe -DirectoryPath $canonOutputRoot -RoleLabel 'Output' -MissingOrIoErrorCode 'OUTPUT_WRITE_FAILED' -ReparseErrorCode 'OUTPUT_WRITE_FAILED'

        $destStillAbsent = $false
        try {
            $null = [System.IO.File]::GetAttributes($fullDest)
        } catch [System.IO.FileNotFoundException] {
            $destStillAbsent = $true
        } catch [System.IO.DirectoryNotFoundException] {
            $destStillAbsent = $true
        }
        if (-not $destStillAbsent) {
            throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Destination guest-result.json appeared before publish.')
        }

        [System.IO.File]::Move($fullTemp, $fullDest)
        $tempCreated = $false
        return $fullDest
    } catch {
        $parsed = Parse-UpgradeProofError -Exception $_.Exception
        if ($null -ne $parsed) {
            throw
        }
        throw (New-UpgradeProofError -Code 'OUTPUT_WRITE_FAILED' -Message 'Failed to publish guest-result.json atomically without overwrite.')
    } finally {
        if ($null -ne $stream) {
            $stream.Dispose()
        }
        if ($tempCreated) {
            try {
                $tmpAttrs = [System.IO.File]::GetAttributes($fullTemp)
                if ((($tmpAttrs -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) -and (($tmpAttrs -band [System.IO.FileAttributes]::Directory) -eq 0)) {
                    [System.IO.File]::Delete($fullTemp)
                }
            } catch {
                # Best-effort rollback of our own temporary file only.
            }
        }
    }
}

function Invoke-UpgradeProofGuestBootstrap {
    param(
        [Parameter(Mandatory = $false)][string]$InputRoot = $script:FIXED_GUEST_INPUT_ROOT,
        [Parameter(Mandatory = $false)][string]$OutputRoot = $script:FIXED_GUEST_OUTPUT_ROOT
    )

    [object]$verifiedRunId = $null
    [object]$manifestSha256 = $null
    [object]$contractSha256 = $null
    [int]$verifiedFileCount = 0
    [Int64]$verifiedTotalBytes = 0

    [string]$finalStatus = 'FAILED'
    [object]$finalErrorCode = 'INPUT_READ_FAILED'
    [string]$finalMessage = 'Guest bootstrap verification failed.'

    try {
        $canonInputRoot = Test-UpgradeProofRootPathLexical -Path $InputRoot -ErrorCode 'INPUT_READ_FAILED' -RoleLabel 'Input'
        Assert-UpgradeProofDirectorySafe -DirectoryPath $canonInputRoot -RoleLabel 'Input' -MissingOrIoErrorCode 'INPUT_READ_FAILED' -ReparseErrorCode 'REPARSE_POINT_REJECTED'

        $manifestPath = Resolve-UpgradeProofConfinedInputFile -CanonInputRoot $canonInputRoot -Segments @($script:MANIFEST_FILE_NAME) -MissingCode 'MISSING_FILE'
        $manifestData = Read-UpgradeProofBoundedManifestBytes -ManifestPath $manifestPath
        $manifestSha256 = $manifestData.Sha256Lower

        $rootNode = ConvertFrom-UpgradeProofStrictJson -Bytes $manifestData.Bytes
        $manifest = Test-UpgradeProofManifest -RootNode $rootNode
        $verifiedRunId = $manifest.RunId

        $expectedPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $null = $expectedPaths.Add($script:MANIFEST_FILE_NAME)
        $null = $expectedPaths.Add($manifest.ContractSnapshot.NormalizedPosix)
        foreach ($entry in $manifest.Files) {
            $null = $expectedPaths.Add($entry.NormalizedPosix)
        }

        Assert-UpgradeProofNoUnexpectedFiles -CanonInputRoot $canonInputRoot -ExpectedRelativePaths $expectedPaths

        $contractPath = Resolve-UpgradeProofConfinedInputFile -CanonInputRoot $canonInputRoot -Segments $manifest.ContractSnapshot.Segments -MissingCode 'MISSING_FILE'
        $contractMax = [Math]::Min($script:MAX_INDIVIDUAL_FILE_BYTES, $script:MAX_AGGREGATE_PAYLOAD_BYTES)
        $contractDigest = Get-UpgradeProofStreamFileDigest -FilePath $contractPath -ExpectedSizeBytes $manifest.ContractSnapshot.SizeBytes -MaxAllowedBytes $contractMax

        if (-not [string]::Equals($contractDigest.Sha256Lower, $manifest.ContractSnapshot.Sha256Lower, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw (New-UpgradeProofError -Code 'HASH_MISMATCH' -Message 'contract.snapshot.json failed SHA-256 verification.')
        }

        $contractSha256 = $contractDigest.Sha256Lower
        $verifiedFileCount = 1
        $verifiedTotalBytes = $contractDigest.SizeBytes

        foreach ($entry in $manifest.Files) {
            $remainingBudget = $script:MAX_AGGREGATE_PAYLOAD_BYTES - $verifiedTotalBytes
            if ($remainingBudget -lt 0) {
                throw (New-UpgradeProofError -Code 'RESOURCE_LIMIT_EXCEEDED' -Message 'Aggregate staged payload size exceeds the 8 GiB limit.')
            }
            $entryMax = [Math]::Min($script:MAX_INDIVIDUAL_FILE_BYTES, $remainingBudget)

            $payloadPath = Resolve-UpgradeProofConfinedInputFile -CanonInputRoot $canonInputRoot -Segments $entry.Segments -MissingCode 'MISSING_FILE'
            $payloadDigest = Get-UpgradeProofStreamFileDigest -FilePath $payloadPath -ExpectedSizeBytes $entry.SizeBytes -MaxAllowedBytes $entryMax

            if (-not [string]::Equals($payloadDigest.Sha256Lower, $entry.Sha256Lower, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw (New-UpgradeProofError -Code 'HASH_MISMATCH' -Message 'A staged payload file failed SHA-256 verification.')
            }

            $verifiedFileCount++
            $verifiedTotalBytes += $payloadDigest.SizeBytes
        }

        $finalStatus = 'READY'
        $finalErrorCode = $null
        $finalMessage = 'All staged input files passed integrity verification.'
    } catch {
        $parsed = Parse-UpgradeProofError -Exception $_.Exception
        if ($null -ne $parsed) {
            $finalStatus = 'FAILED'
            $finalErrorCode = $parsed.Code
            $finalMessage = $parsed.Message
        } else {
            $finalStatus = 'FAILED'
            $finalErrorCode = 'INPUT_READ_FAILED'
            $finalMessage = 'An unexpected error occurred during staged input verification.'
        }
    }

    try {
        $null = Write-UpgradeProofGuestResult `
            -OutputRoot $OutputRoot `
            -RunId $verifiedRunId `
            -BootstrapStatus $finalStatus `
            -ManifestSha256 $manifestSha256 `
            -ContractSha256 $contractSha256 `
            -VerifiedFileCount $verifiedFileCount `
            -VerifiedTotalBytes $verifiedTotalBytes `
            -ErrorCode $finalErrorCode `
            -Message $finalMessage
    } catch {
        $parsedOut = Parse-UpgradeProofError -Exception $_.Exception
        if ($null -ne $parsedOut) {
            [Console]::Error.WriteLine("$($parsedOut.Code): $($parsedOut.Message)")
        } else {
            [Console]::Error.WriteLine('OUTPUT_WRITE_FAILED: Failed to write bounded guest bootstrap result.')
        }
        return $script:EXIT_OUTPUT_WRITE_FAILED
    }

    if ($finalStatus -eq 'READY') {
        return $script:EXIT_READY
    }
    return $script:EXIT_VERIFICATION_FAILED
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $exitCode = Invoke-UpgradeProofGuestBootstrap -InputRoot $script:FIXED_GUEST_INPUT_ROOT -OutputRoot $script:FIXED_GUEST_OUTPUT_ROOT
        exit $exitCode
    } catch {
        [Console]::Error.WriteLine('OUTPUT_WRITE_FAILED: Unhandled bootstrap entrypoint failure.')
        exit $script:EXIT_INTERNAL_ERROR
    }
}
