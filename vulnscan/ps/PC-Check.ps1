<#
  PC 보안 점검
  설치된 프로그램을 취약점 자료(vulndb.dat)와 대조하고, Windows 보안 설정을 확인해 HTML 보고서를 만든다.
  레지스트리는 읽기만 하고, 인터넷에 접속하지 않는다. 판정 규칙은 vulnscan/match.py 와 같다.
#>
param(
    [string]$DbFile,          # 취약점 자료 묶음
    [string]$OutDir,
    [string]$ProgramsJson,   # 다른 PC의 설치 목록(JSON)을 점검할 때
    [switch]$NoOpen,
    [switch]$Yes,            # 묻지 않고 바로 점검하고 끝낸다
    [string]$SecurityJson,   # 보안 설정 결과를 파일로 넘길 때 (시험용)
    [string]$JsonOut         # 판정 결과를 파일로 남길 때 (시험용)
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $DbFile) { $DbFile = Join-Path $here 'vulndb.dat' }
if (-not $OutDir) { $OutDir = Join-Path (Split-Path -Parent $here) '점검 결과' }   # 실행 파일 옆에 모은다

Add-Type -AssemblyName System.Web.Extensions
$json = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$json.MaxJsonLength = [int]::MaxValue
function Read-Json($path) { $json.DeserializeObject([IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)) }
# 취약점 자료는 파일 하나(압축 묶음)에 담겨 있고, 설치된 프로그램에 해당하는 것만 꺼내 읽는다
Add-Type -AssemblyName System.IO.Compression.FileSystem
$script:db = $null
function Read-DbJson($name) {
    if (-not $script:db) { $script:db = [IO.Compression.ZipFile]::OpenRead($DbFile) }
    $reader = New-Object IO.StreamReader($script:db.GetEntry($name).Open(), [Text.Encoding]::UTF8)
    try { $json.DeserializeObject($reader.ReadToEnd()) } finally { $reader.Dispose() }
}

. (Join-Path $here 'security.ps1')

# ---------------- 버전
# 버전마다 '순서대로 비교되는 문자열'을 한 번만 만들어 두면 비교가 문자열 비교 한 번으로 끝난다.
# 숫자 조각은 '1'+20자리, 글자 조각은 '0'+글자. 모자란 자리는 0 으로 채운다.
$script:keys = New-Object 'System.Collections.Generic.Dictionary[string,string]'
$script:branches = New-Object 'System.Collections.Generic.Dictionary[string,string]'
$script:lengths = New-Object 'System.Collections.Generic.Dictionary[string,int]'
$zero = '1' + ('0' * 20)
function Add-VKey([string]$v) {
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($m in [regex]::Matches($v.ToLower().TrimStart('v'), '\d+|[a-z]+')) {
        if ($m.Value[0] -ge [char]'0' -and $m.Value[0] -le [char]'9') { $list.Add('1' + $m.Value.TrimStart('0').PadLeft(20, '0')) }
        else { $list.Add('0' + $m.Value) }
    }
    while ($list.Count -and $list[$list.Count - 1] -ceq $zero) { $list.RemoveAt($list.Count - 1) }
    $script:lengths[$v] = $list.Count
    $script:branches[$v] = [string]::Join('/', $list.GetRange(0, [Math]::Min(2, $list.Count)))
    while ($list.Count -lt 10) { $list.Add($zero) }
    $script:keys[$v] = [string]::Join([string][char]1, $list)
}
function Compare-Version([string]$a, [string]$b) {
    if (-not $script:keys.ContainsKey($a)) { Add-VKey $a }
    if (-not $script:keys.ContainsKey($b)) { Add-VKey $b }
    return [string]::CompareOrdinal($script:keys[$a], $script:keys[$b])
}
function Get-Branch([string]$v) {
    if (-not $script:keys.ContainsKey($v)) { Add-VKey $v }
    return $script:branches[$v]
}
function Get-Length([string]$v) {
    if (-not $script:keys.ContainsKey($v)) { Add-VKey $v }
    return $script:lengths[$v]
}
# row: cve, version, start_inc, start_exc, end_inc, end_exc. 해당하면 해결 버전 설명, 아니면 $null
function Test-Affected([string]$ver, $row) {
    $si = $row[2]; $se = $row[3]; $ei = $row[4]; $ee = $row[5]
    if (-not ($si -or $se -or $ei -or $ee)) {
        $exact = $row[1]
        if ($exact -ne '*' -and $exact -ne '-' -and $exact -ne '' -and (Compare-Version $ver $exact) -eq 0) { return '' }
        return $null
    }
    if ($ee) { if ((Compare-Version $ver $ee) -ge 0) { return $null } }
    if ($si) { if ((Compare-Version $ver $si) -lt 0) { return $null } }
    if ($se) { if ((Compare-Version $ver $se) -le 0) { return $null } }
    if ($ei) { if ((Compare-Version $ver $ei) -gt 0) { return $null } }
    if ($ee) { return "$ee 이상" }
    if ($ei) { return "$ei 초과" }
    return ''
}
# 같은 계열(major.minor)의 수정 버전 이상이면 넓은 범위의 행은 무시한다
function Test-Patched([string]$ver, $hit, $group) {
    $mine = Get-Branch $ver
    if ($hit[2] -and (Get-Branch $hit[2]) -ceq $mine) { return $false }
    foreach ($r in $group) {
        if ($r[5] -and (Get-Branch $r[5]) -ceq $mine -and (Get-Length $r[5]) -ge 3 -and (Compare-Version $ver $r[5]) -ge 0) { return $true }
    }
    return $false
}

$V = 'v?(\d+(?:[._\-]\d+)*[a-z]?)'
# '2.0 이상 2.5 미만' 같은 국문 표기 판정. 해석할 수 없으면 $null
function Test-KrAffected([string]$ver, [string]$text) {
    if ($text -match '^\s*(전|모든)\s*버전\s*$') { return $true }
    $hit = $false; $parsed = $false
    foreach ($raw in ($text -split "\n|,")) {
        $line = ($raw -replace '\([^)]*\)', '').Trim()
        if (-not $line) { continue }
        $lo = [regex]::Match($line, "$V\s*(?:버전)?\s*(이상|초과|부터)")
        $hi = [regex]::Match($line, "$V(?:/\.?\d+)*\s*(?:버전)?\s*(미만|이하|및\s*이전|이전|까지)")
        $tilde = [regex]::Match($line, "$V\s*~\s*$V")
        $exact = [regex]::Match($line, "^$V(?:\s*버전)?$")
        if ($tilde.Success -and -not ($lo.Success -or $hi.Success)) {
            $parsed = $true
            if ((Compare-Version $ver $tilde.Groups[1].Value) -ge 0 -and (Compare-Version $ver $tilde.Groups[2].Value) -le 0) { $hit = $true }
        }
        elseif ($lo.Success -or $hi.Success) {
            $parsed = $true
            $ok = $true
            if ($lo.Success) {
                $c = Compare-Version $ver $lo.Groups[1].Value
                if ($lo.Groups[2].Value -eq '초과') { $ok = $ok -and $c -gt 0 } else { $ok = $ok -and $c -ge 0 }
            }
            if ($hi.Success) {
                $c = Compare-Version $ver $hi.Groups[1].Value
                if ($hi.Groups[2].Value -in '미만', '이전') { $ok = $ok -and $c -lt 0 } else { $ok = $ok -and $c -le 0 }
            }
            if ($ok) { $hit = $true }
        }
        elseif ($exact.Success) {
            $parsed = $true
            if ((Compare-Version $ver $exact.Groups[1].Value) -eq 0) { $hit = $true }
        }
    }
    if ($parsed) { return $hit }
    return $null
}

# ---------------- 이름
function Get-CleanName([string]$name, [string]$version) {
    $s = $name -replace '\([^)]*\)|\[[^\]]*\]', ' '
    $s = $s -replace '\b(x64|x86|64-bit|32-bit|amd64)\b', ' '
    if ($version) { $s = $s.Replace($version, ' ') }
    $s = $s -replace '\s(-\s*)?v?\d+(\.\d+)+.*$', ' '
    return ($s -replace '\s+', ' ').Trim(' -'.ToCharArray())
}
function Get-RealVersion($prog) {
    if ($prog.name -cmatch '^Python (\d+\.\d+\.\d+)') { return $Matches[1] }   # 레지스트리 버전은 실제 버전과 다름
    if (-not $prog.version) {
        $m = [regex]::Match($prog.name, '\d+(\.\d+)+')
        return $m.Value
    }
    return $prog.version
}
function Get-Tokens([string]$s) { foreach ($m in [regex]::Matches($s.ToLower(), '[a-z0-9가-힣]{3,}')) { $m.Value } }
function Get-Candidates($prog) {
    foreach ($a in $index.aliases) {
        if ([regex]::IsMatch($prog.name, $a[0], 'IgnoreCase')) {
            return , @(foreach ($c in $a[1]) { $p = $c.Split(':', 2); , @($p[0], $p[1], '확정') })
        }
    }
    $base = (Get-CleanName $prog.name $prog.version).ToLower()
    $pub = @(Get-Tokens $prog.publisher | Where-Object { $_ -notin 'inc', 'corp', 'corporation', 'ltd', 'llc', 'software', 'the', 'company', 'technologies' })
    if (-not $base -or -not $pub.Count) { return , @() }
    $names = @($base.Replace(' ', '_'))
    $i = $base.IndexOf(' ')
    if ($i -gt 0 -and $base.Substring(0, $i) -in $pub) { $names += $base.Substring($i + 1).Replace(' ', '_') }
    $out = @(foreach ($n in ($names | Select-Object -Unique)) {
            foreach ($vendor in $byProduct[$n]) {
                if (@(Get-Tokens $vendor | Where-Object { $_ -in $pub }).Count) { , @($vendor, $n, '추정') }
            }
        })
    return , $out
}
function Get-Norm([string]$s) { return ($s.ToLower() -replace '[^a-z0-9가-힣+]', '') }
function Get-MyNames($prog) {
    $base = Get-CleanName $prog.name $prog.version
    $mine = @(Get-Norm $base)
    $words = @($base -split '\s+')
    if ($words.Count -gt 1 -and $prog.publisher.ToLower().Contains($words[0].ToLower())) { $mine += Get-Norm ($words[1..($words.Count - 1)] -join ' ') }
    return , $mine
}

# ---------------- 점수
function Get-FindingScore($cvss, $kev, $hasKr) {
    $s = if ($null -ne $cvss) { [double]$cvss * 10 } else { 50 }
    if ($kev) { $s = [Math]::Max($s + 20, 90) }
    if ($hasKr) { $s += 5 }
    return [int][Math]::Min([Math]::Round($s), 100)
}
function Get-Level([int]$s) {
    if ($s -ge 90) { '긴급' } elseif ($s -ge 70) { '높음' } elseif ($s -ge 40) { '보통' } elseif ($s -gt 0) { '낮음' } else { '해당 없음' }
}
function New-Finding($cveId, $info, [string]$confidence, [string]$fixed, $advisory) {
    $kr = New-Object System.Collections.ArrayList
    if ($info) { foreach ($a in $info[5]) { [void]$kr.Add(@($a[0], $a[1], $a[2])) } }
    if ($advisory -and -not @($kr | Where-Object { $_[0] -ceq $advisory[0] -and $_[1] -ceq $advisory[1] -and $_[2] -ceq $advisory[2] }).Count) {
        $kr.Insert(0, $advisory)
    }
    $cvss = if ($info) { $info[0] } else { $null }
    $kev = [bool]($info -and $info[3])
    $desc = if ($info -and $info[4]) { $info[4] } elseif ($advisory) { $advisory[0] } else { '' }
    return @{
        id = $(if ($cveId) { $cveId } else { '국내 권고(CVE 없음)' }); cvss = $cvss; cvssVersion = $(if ($info) { $info[1] })
        kev = $kev; fixed = $fixed; confidence = $confidence; description = $desc; advisories = $kr
        score = (Get-FindingScore $cvss $kev $kr.Count)
    }
}

# ---------------- 설치 목록
function Get-InstalledPrograms {
    $path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $views = @(@('LocalMachine', 'Registry64'), @('LocalMachine', 'Registry32'), @('CurrentUser', 'Default'))
    $found = New-Object 'System.Collections.Generic.Dictionary[string,object]'
    foreach ($view in $views) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($view[0], $view[1])
        $root = $base.OpenSubKey($path)
        if (-not $root) { continue }
        foreach ($sub in $root.GetSubKeyNames()) {
            try { $key = $root.OpenSubKey($sub) } catch { continue }
            if (-not $key) { continue }
            $name = ([string]$key.GetValue('DisplayName', '')).Trim()
            # 시스템 구성요소와 업데이트 항목은 제외
            if ($name -and $key.GetValue('SystemComponent', 0) -ne 1 -and -not $key.GetValue('ParentKeyName', '')) {
                $item = @{ name = $name; version = ([string]$key.GetValue('DisplayVersion', '')).Trim(); publisher = ([string]$key.GetValue('Publisher', '')).Trim() }
                $found["$name`0$($item.version)"] = $item
            }
            $key.Close()
        }
    }
    return @($found.Values | Sort-Object { $_.name.ToLower() })
}

# ---------------- 점검
function Invoke-Scan($programs) {
    $results = New-Object System.Collections.ArrayList
    $n = 0
    foreach ($prog in $programs) {
        $n++
        Write-Progress -Activity '취약점 정보와 대조하는 중' -Status $prog.name -PercentComplete (100 * $n / $programs.Count)
        $ver = [string](Get-RealVersion $prog)
        $cands = Get-Candidates $prog
        $found = [ordered]@{}
        $review = [ordered]@{}
        $known = $false
        foreach ($c in $cands) {
            $file = $index.products["$($c[0]):$($c[1])"]
            if (-not $file) { continue }
            $known = $true
            if (-not $ver) { continue }
            $data = Read-DbJson $file
            $groups = [ordered]@{}
            foreach ($row in $data.rows) {
                if (-not $groups.Contains($row[0])) { $groups[$row[0]] = New-Object System.Collections.ArrayList }
                [void]$groups[$row[0]].Add($row)
            }
            foreach ($id in $groups.Keys) {
                if ($found.Contains($id)) { continue }
                foreach ($row in $groups[$id]) {
                    $fixed = Test-Affected $ver $row
                    if ($null -ne $fixed -and -not (Test-Patched $ver $row $groups[$id])) {
                        $f = New-Finding $id $data.cve[$id] $c[2] $fixed $null
                        # CPE 에 운영체제 구분 없이 설명에만 다른 플랫폼 전용이라고 적힌 CVE
                        $other = $f.description -cmatch '\b(?:Chrome|Firefox|Edge) (?:(?:on|for) )+(?:Android|iOS|macOS|Mac|Linux|ChromeOS)\b' -and -not $f.description.Contains('Windows')
                        if (-not $other) { $found[$id] = $f; break }
                    }
                }
            }
        }
        $krMatched = $false
        $mine = Get-MyNames $prog
        foreach ($entry in $krRows) {
            $row = $entry[0]
            $same = $false
            foreach ($theirs in $entry[1]) { if ($theirs -cin $mine) { $same = $true; break } }
            if (-not $same) { continue }
            $krMatched = $true
            $adv = @($row.title, $row.url, $row.date)
            $hit = if ($ver) { Test-KrAffected $ver $row.affected } else { $null }
            $key = if ($row.cve) { $row.cve } else { $row.url }
            if ($hit -eq $true) {
                if (-not $found.Contains($key)) {
                    $info = if ($row.cve) { $index.krCve[$row.cve] }
                    $found[$key] = New-Finding $row.cve $info '국내 권고' $row.fixed $adv
                }
            }
            elseif ($null -eq $hit) { $review[$row.url] = @{ title = $row.title; url = $row.url; affected = $row.affected } }
        }
        $findings = @($found.Values | Sort-Object @{ e = { - $_.score } }, @{ e = { $_.id } })
        $score = 0
        if ($findings.Count) { $score = [Math]::Min(100, $findings[0].score + [Math]::Min(5, [Math]::Floor(($findings.Count - 1) / 5))) }
        $rec = ''; $note = ''
        if ($findings.Count) {
            $fixes = @(foreach ($f in $findings) { if ($f.fixed.EndsWith(' 이상')) { $x = $f.fixed.Substring(0, $f.fixed.Length - 3); if ((Get-Length $x)) { $x } } })
            $same = @($fixes | Where-Object { (Get-Branch $_) -ceq (Get-Branch $ver) })
            $best = ''
            foreach ($x in $(if ($same.Count) { $same } else { $fixes })) { if (-not $best -or (Compare-Version $x $best) -gt 0) { $best = $x } }
            $rec = if ($best) { "$best 이상" } else { '공급사 최신 버전' }
            if ($prog.name -cmatch '^Python 3\.12\.' -and $best -and (Compare-Version $best '3.12.10') -gt 0) {
                $rec = '3.13 이상 최신 버전'
                $note = '3.12.11부터는 공식 Windows 설치 파일이 제공되지 않아 상위 버전으로 올려야 합니다.'
            }
        }
        $download = ''
        foreach ($p in $index.vendorPages) { if ([regex]::IsMatch($prog.name, $p[0], 'IgnoreCase')) { $download = $p[1]; break } }
        $matched = [bool]$ver -and ($known -or $krMatched)
        $status = if ($findings.Count) { '취약' } elseif ($review.Count) { '확인 필요' } elseif ($matched) { '알려진 취약점 없음' } else { '확인 불가' }
        [void]$results.Add(@{
                name = $prog.name; checkedVersion = $ver; findings = $findings; review = @($review.Values)
                score = [int]$score; recommended = $rec; note = $note; download = $download; status = $status
            })
    }
    Write-Progress -Activity '취약점 정보와 대조하는 중' -Completed
    $sorted = @($results | Sort-Object @{ e = { - $_.score } }, @{ e = { $_.status -eq '확인 불가' } }, @{ e = { $_.name.ToLower() } })
    return @{ programs = $sorted }
}

# ---------------- 보고서 (vulnscan/report.py 와 같은 화면)
function Protect-Html($s) { return [Net.WebUtility]::HtmlEncode([string]$s) }
function Get-Link([string]$url, [string]$text, [string]$cls) {
    if (-not $url.StartsWith('https://')) { return Protect-Html $text }
    return "<a class=`"$cls`" href=`"$(Protect-Html $url)`" target=`"_blank`" rel=`"noreferrer`">$(Protect-Html $text)</a>"
}
function Get-Badge([string]$name) { return "<span class=`"level $(($name -split ' ')[-1])`">$name</span>" }
# pages: @(@(주소, 이름), ...), here: 지금 쪽의 번호
function Get-Page([string]$title, [int]$here, $pages, [string]$note, [string]$body) {
    $nav = ''
    for ($n = 0; $n -lt $pages.Count; $n++) { $nav += "<a href='$(Protect-Html $pages[$n][0])' class='$(if ($n -eq $here) { 'on' })'>$($pages[$n][1])</a>" }
    return "<!doctype html><html lang='ko'><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content=`"default-src 'none'; style-src 'unsafe-inline'`">" +
    "<meta name='viewport' content='width=device-width,initial-scale=1'><title>$(Protect-Html $title)</title><style>$($index.css)</style></head><body>" +
    "<header><div><b>PC 보안 점검</b><nav>$nav</nav><span>$note</span></div></header><main>$body</main></body></html>"
}
# 좁은 화면에서는 한 줄씩 쌓는다. rows: 줄마다 @(@(내용, 클래스, 이름), ...)
function Get-Table($heads, $rows) {
    $body = New-Object System.Text.StringBuilder
    foreach ($row in $rows) {
        [void]$body.Append('<tr>')
        foreach ($c in $row) {
            $cls = if ($c[1]) { " class=`"$($c[1])`"" } else { '' }
            $label = if ($c[2]) { " data-label=`"$($c[2])`"" } else { '' }
            [void]$body.Append("<td$cls$label>$($c[0])</td>")
        }
        [void]$body.Append('</tr>')
    }
    return "<div class='scroll'><table class='stack'><thead><tr>$(-join @($heads | ForEach-Object { "<th>$_</th>" }))</tr></thead><tbody>$body</tbody></table></div>"
}
# 보안 점수는 100점에서 뺀다 (vulnscan/report.py 와 같은 값)
$ProgramCost = @{ '긴급' = 20; '높음' = 10; '보통' = 5; '낮음' = 2 }
$SettingCost = @{ '상' = 10; '중' = 5; '하' = 2 }
$ProgramMax = 60; $SettingMax = 40
function Get-SecurityScore($result) {
    $programs = 0; $settings = 0; $checked = $false
    foreach ($p in $result.programs) { if ($p.findings.Count) { $programs += $ProgramCost[(Get-Level $p.score)] } }
    if ($result.security) {
        foreach ($c in @($result.security.items)) {
            if ($null -ne $c.ok) { $checked = $true }
            if ($c.ok -eq $false) { $settings += $SettingCost[$c.level] }
        }
    }
    $score = 100 - [Math]::Min($programs, $ProgramMax) - [Math]::Min($settings, $SettingMax)
    return @{ score = [int]$score; programs = [int]$programs; settings = [int]$settings; checked = $checked }
}
function Get-Grade([int]$score) { if ($score -ge 90) { '안전' } elseif ($score -ge 70) { '주의' } elseif ($score -ge 40) { '위험' } else { '매우 위험' } }
function Get-PartCard([string]$title, [int]$total, [int]$limit, [string]$detail) {
    $lost = [Math]::Min($total, $limit)
    $over = if ($total -gt $limit) { " 합계는 ${total}점이지만 ${limit}점까지만 뺍니다." } else { '' }
    $mark = if ($lost) { "<strong>-${lost}점</strong>" } else { "<strong class=`"zero`">감점 없음</strong>" }
    return "<div class='card part'><div>$title</div>$mark<p class='muted'>$detail$over</p></div>"
}
function Get-SettingAction($c) {
    $how = Protect-Html $c.fix
    if ([string]$c.open -cmatch '^(ms-settings|windowsdefender):') { $how = "<a class='btn' href='$(Protect-Html $c.open)'>설정 열기</a><div class='muted'>$how</div>" }
    return $how
}
# 개선 조치: 업데이트할 프로그램과 바꿀 설정을 급한 순서로 합친다
function Get-Actions($result, [string]$detail) {
    $items = New-Object System.Collections.ArrayList
    $risky = @($result.programs | Where-Object { $_.findings.Count })
    for ($i = 0; $i -lt $risky.Count; $i++) {
        $p = $risky[$i]
        $kev = @($p.findings | Where-Object { $_.kev }).Count
        $note = if ($p.note) { "<div class='muted'>$(Protect-Html $p.note)</div>" } else { '' }
        $how = if ($p.download) { Get-Link $p.download '업데이트 받기' 'btn' } else { '공급사에서 최신 버전 설치' }
        $count = "<div class='muted'>프로그램, <a class='nw' href='$detail#p$i'>취약점 $('{0:N0}' -f $p.findings.Count)건</a>$(if ($kev) { ", 실제 악용 ${kev}건" })</div>"
        [void]$items.Add(@((Get-Level $p.score), "<b>$(Protect-Html $p.name)</b>$count", "<span class='nw'>$(Protect-Html $p.checkedVersion)</span>",
                "<span class='ver'>$(Protect-Html $p.recommended.Replace(' 최신 버전', ''))</span>$note", "-$($ProgramCost[(Get-Level $p.score)])점", $how))
    }
    $rankOf = @{ '상' = '높음'; '중' = '보통'; '하' = '낮음' }
    if ($result.security) {
        foreach ($c in @($result.security.items)) {
            if ($c.ok -eq $false) {
                $how = Get-SettingAction $c
                [void]$items.Add(@($rankOf[$c.level], "<b>$(Protect-Html $c.name)</b><div class='muted'>보안 설정</div>", (Protect-Html $c.current),
                        "<span class='ver'>$(Protect-Html $c.recommend)</span>", "-$($SettingCost[$c.level])점", $how))
            }
        }
    }
    $sorted = New-Object System.Collections.ArrayList
    foreach ($rank in '긴급', '높음', '보통', '낮음') { foreach ($x in $items) { if ($x[0] -eq $rank) { [void]$sorted.Add($x) } } }
    foreach ($p in $result.programs) {
        foreach ($a in $p.review) {
            [void]$sorted.Add(@('확인', "<b>$(Protect-Html $p.name)</b><div class='muted'>$(Get-Link $a.url $a.title '')</div>",
                    (Protect-Html $p.checkedVersion), "영향 버전 $(Protect-Html $a.affected)", '-', '버전 직접 확인'))
        }
    }
    if ($result.security) {
        foreach ($c in @($result.security.items)) {
            if ($c.manual) {
                [void]$sorted.Add(@('확인', "<b>$(Protect-Html $c.name)</b><div class='muted'>보안 설정</div>", (Protect-Html $c.current),
                        "<span class='ver'>$(Protect-Html $c.recommend)</span>", '-', (Get-SettingAction $c)))
            }
        }
    }
    return , $sorted
}
function Get-Dashboard($result, [string]$hostName, $warnings, [string]$detailName) {
    $detail = Protect-Html $detailName
    $s = Get-SecurityScore $result
    $score = $s.score
    $grade = Get-Grade $score
    $risky = @($result.programs | Where-Object { $_.findings.Count })
    $all = @(if ($result.security) { $result.security.items })
    $bad = @($all | Where-Object { $_.ok -eq $false }).Count
    $unknown = @($all | Where-Object { $null -eq $_.ok }).Count
    $head = @{ '안전' = '잘 관리되고 있습니다'; '주의' = '몇 가지를 고치면 더 안전합니다'; '위험' = '지금 조치가 필요합니다'; '매우 위험' = '바로 조치해 주세요' }[$grade]
    $ring = if ($score -ge 90) { '' } elseif ($score -ge 70) { ' warn' } else { ' act' }
    $hero = "<div class='cards'><div class='card summary'><div class='ring$ring' role='img' aria-label='보안 점수 ${score}점, 100점 만점'><b>$score</b></div>" +
    "<div><strong>${grade}: $head</strong></div></div></div>"
    $parts = Get-PartCard '프로그램 취약점' $s.programs $ProgramMax $(if ($risky.Count) { "업데이트가 필요한 프로그램 $($risky.Count)개." } else { '업데이트가 필요한 프로그램이 없습니다.' })
    if ($s.checked) {
        $text = if ($bad) { "권장과 다른 설정 ${bad}개." } else { '확인한 설정은 모두 권장대로입니다.' }
        if ($unknown) { $text += " 확인하지 못한 ${unknown}개는 빼지 않았습니다." }
        $parts += Get-PartCard 'PC 보안 설정' $s.settings $SettingMax $text
    }
    else { $parts += "<div class='card part'><div>PC 보안 설정</div><p><b>확인하지 못했습니다.</b> 안전하다는 뜻이 아닙니다. 점수에는 프로그램만 반영했습니다.</p></div>" }
    $items = Get-Actions $result $detail
    $rows = @(foreach ($x in $items) {
            , @(@((Get-Badge $x[0]), 'nw', ''), @($x[1], '', ''), @($x[2], '', '지금'), @($x[3], '', '권장'), @($x[4], 'nw', '감점'), @($x[5], 'how', ''))
        })
    $todo = if ($rows.Count) {
        "<p class='muted lead'>'설정 열기'를 누르면 Windows 설정 화면이 열립니다. 브라우저가 열지 물으면 '열기'를 누르세요. 바꾼 뒤 다시 점검하면 점수에 반영됩니다.</p>" +
        (Get-Table @('우선순위', '항목', '지금', '권장', '감점', '조치하기') $rows)
    }
    else { "<div class='card summary'><p>지금 조치할 항목이 없습니다.</p></div>" }
    $body = "<h1>내 PC 보안 점수</h1><div class='muted'>$(Protect-Html $hostName) PC, $(Get-Date -Format 'yyyy년 MM월 dd일 HH:mm') 점검</div>" +
    "$hero<div class='cards'>$parts</div><h2>개선 조치 $($items.Count)건</h2>$todo<p class='muted'>$((@($warnings) | ForEach-Object { Protect-Html $_ }) -join '<br>')</p>"
    $asof = if ($index.updated) { $index.updated.Substring(0, 10) } else { '기록 없음' }
    return Get-Page "PC 보안 점검 - $hostName" 0 @(@('#', '요약과 조치'), @($detailName, '상세 분석')) "정보 기준일 $(Protect-Html $asof)" $body
}
function Get-Kinds([string]$description) {
    $found = New-Object System.Collections.ArrayList
    foreach ($t in $index.types) { if ([regex]::IsMatch($description, $t[1], 'IgnoreCase')) { [void]$found.Add([string]$t[0]) } }
    if ($found.Contains('코드 실행') -and [regex]::IsMatch($description, $index.remote, 'IgnoreCase')) { $found[$found.IndexOf('코드 실행')] = '원격 코드 실행' }
    if ($found.Contains('인증 우회')) { $found.Remove('보안 기능 우회') }
    return , $found
}
function Get-ProgramCard([int]$i, $p) {
    $counts = @{ '긴급' = 0; '높음' = 0; '보통' = 0; '낮음' = 0 }
    $effects = @{}
    $links = New-Object System.Collections.Specialized.OrderedDictionary
    $kev = 0
    foreach ($f in $p.findings) {
        $counts[$(if ($f.score) { Get-Level $f.score } else { '낮음' })]++
        if ($f.kev) { $kev++ }
        foreach ($kind in (Get-Kinds ([string]$f.description))) { $effects[$kind] = 1 + $effects[$kind] }
        foreach ($a in $f.advisories) { $links[[string]$a[1]] = $a }
    }
    $chips = -join @(foreach ($n in '긴급', '높음', '보통', '낮음') { if ($counts[$n]) { "<span class='level $n'>$n $('{0:N0}' -f $counts[$n])</span>" } })
    $risks = @(foreach ($e in $index.effects) { if ($effects.ContainsKey([string]$e[0])) { "<li><b>$($e[0])</b> $('{0:N0}' -f $effects[[string]$e[0]])건: $($e[1])</li>" } }) | Select-Object -First 4
    $notices = -join @($links.Values | Select-Object -First 3 | ForEach-Object { "<li>$(Get-Link $_[1] $_[0] '')</li>" })
    $button = if ($p.download) { Get-Link $p.download '업데이트 받기' 'btn' } else { '공급사에서 최신 버전을 설치하세요.' }
    $html = "<section class='card item' id='p$i'><h3>$(Get-Badge (Get-Level $p.score)) $(Protect-Html $p.name)</h3>" +
    "<p class='muted'>지금 버전 $(Protect-Html $p.checkedVersion)</p><p class='chips'><b>취약점 $('{0:N0}' -f $p.findings.Count)건</b>$chips</p>"
    if ($kev) { $html += "<p class='alert'>이 가운데 $('{0:N0}' -f $kev)건은 실제 공격에 이미 쓰였습니다.</p>" }
    if ($risks) { $html += "<p><b>그대로 두면</b></p><ul>$(-join $risks)</ul>" }
    if ($notices) { $html += "<p><b>국내 보안 권고</b></p><ul>$notices</ul>" }
    $html += "<p>해결: <span class='ver'>$(Protect-Html $p.recommended.Replace(' 최신 버전', ''))</span> 으로 업데이트</p>"
    if ($p.note) { $html += "<p class='muted'>$(Protect-Html $p.note)</p>" }
    return "$html<p>$button</p></section>"
}
function Get-SettingCard($c) {
    $badge = if ($c.ok -eq $false) { "<span class='level 긴급'>취약</span>" } else { "<span class='level'>직접 확인</span>" }
    $why = if ($c.why) { "<p><b>왜 위험한가</b><br>$(Protect-Html $c.why)</p>" } else { '' }
    return "<section class='card item'><h3>$badge $(Protect-Html $c.name)</h3><p>지금: <b>$(Protect-Html $c.current)</b> · 권장: <span class='ver'>$(Protect-Html $c.recommend)</span></p>$why" +
    "<p><b>바꾸는 방법</b></p><div>$(Get-SettingAction $c)</div></section>"
}
function Get-Detail($result, [string]$hostName, [string]$dashboardName) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<h1>상세 분석</h1><div class='muted'>$(Protect-Html $hostName) PC, $(Get-Date -Format 'yyyy년 MM월 dd일 HH:mm')</div><h2>프로그램 위험</h2>")
    $risky = @($result.programs | Where-Object { $_.findings.Count })
    if (-not $risky.Count) { [void]$sb.Append('<p>업데이트가 필요한 프로그램이 없습니다.</p>') }
    for ($i = 0; $i -lt $risky.Count; $i++) { [void]$sb.Append((Get-ProgramCard $i $risky[$i])) }
    [void]$sb.Append('<h2>Windows 보안 설정</h2>')
    if (-not (Get-SecurityScore $result).checked) { [void]$sb.Append('<p>보안 설정을 확인하지 못했습니다. 안전하다는 뜻이 아닙니다.</p>') }
    else {
        $items = @($result.security.items)
        foreach ($lv in '상', '중', '하') { foreach ($c in $items) { if ($c.ok -eq $false -and $c.level -eq $lv) { [void]$sb.Append((Get-SettingCard $c)) } } }
        foreach ($c in $items) { if ($c.manual) { [void]$sb.Append((Get-SettingCard $c)) } }
        $rows = @(foreach ($c in $items) {
                if ($c.ok -eq $false -or $c.manual) { continue }
                $mark = if ($c.ok) { "<span class='level ok'>양호</span>" } else { "<span class='level'>확인 불가</span>" }
                , @(@($mark, 'nw', ''), @("<b>$(Protect-Html $c.name)</b>", '', ''), @((Protect-Html $c.current), '', '지금'), @((Protect-Html $c.why), 'text', ''))
            })
        [void]$sb.Append("<h2>그 밖의 점검 항목</h2>" + (Get-Table @('결과', '항목', '지금', '막아 주는 위험') $rows))
    }
    return Get-Page "상세 분석 - $hostName" 1 @(@($dashboardName, '요약과 조치'), @('#', '상세 분석')) '점검 결과는 이 PC에만 저장됩니다' $sb.ToString()
}

# ---------------- 실행
function Wait-Exit { if (-not $Yes) { Write-Host ''; [void](Read-Host 'Enter 키를 누르면 종료합니다') } }
trap { Write-Host "점검하지 못했습니다: $($_.Exception.Message)"; Wait-Exit; exit 1 }   # 창이 바로 닫히지 않게 알려 준다

Write-Host ''
Write-Host '=============================================='
Write-Host ' PC 보안 점검'
Write-Host '=============================================='
Write-Host '설치된 프로그램의 취약점과 Windows 보안 설정을 확인합니다.'
Write-Host '설정은 읽기만 하고 바꾸지 않으며, 결과를 PC 밖으로 보내지 않습니다.'
if (-not (Test-Path -LiteralPath $DbFile)) {
    Write-Host '취약점 자료 파일이 없습니다. 압축 파일을 모두 풀고, 풀린 폴더에서 다시 실행해 주세요.'
    Wait-Exit
    exit 1
}
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
Write-Host "결과 저장 위치: $OutDir"
Write-Host ''
if (-not $Yes -and (Read-Host '점검을 시작하겠습니까? (Y 입력 후 Enter)').Trim() -ne 'y') {
    Write-Host '점검을 시작하지 않았습니다.'
    Wait-Exit
    exit 0
}
$index = Read-DbJson 'index.json'
$byProduct = @{}
foreach ($pair in $index.products.Keys) {
    $p = $pair.Split(':', 2)
    if (-not $byProduct.ContainsKey($p[1])) { $byProduct[$p[1]] = New-Object System.Collections.ArrayList }
    [void]$byProduct[$p[1]].Add($p[0])
}

$krRows = @(foreach ($row in $index.kr) {
        if ($row.os -and $row.os -notmatch 'windows|윈도|전체') { continue }
        $names = @(foreach ($part in ($row.product -split "\n|,| 및 ")) { $n = Get-Norm (Get-CleanName $part ''); if ($n.Length -ge 3) { $n } })
        if ($names.Count) { , @($row, $names) }
    })

Write-Host '[1/3] 설치된 프로그램을 읽는 중...'
if ($ProgramsJson) { $programs = @(Read-Json $ProgramsJson) } else { $programs = @(Get-InstalledPrograms) }
Write-Host '[2/3] Windows 보안 설정을 확인하는 중...'
$security = $null
try { if ($SecurityJson) { $security = Read-Json $SecurityJson } else { $security = Get-SecurityResult } } catch { }
Write-Host "[3/3] 프로그램 $($programs.Count)개를 취약점 정보와 대조하는 중..."
$result = Invoke-Scan $programs
$result.security = $security

$warnings = @("취약점 정보가 공개된 주요 프로그램을 점검합니다. Windows 업데이트는 'Windows Update'에서 따로 확인해 주세요.")
if (@($index.years -split ',').Count -lt ((Get-Date).Year - 2001)) { $warnings += "CVE DB에 일부 연도만 들어 있습니다: $(if ($index.years) { $index.years } else { '없음' })" }
if (-not $index.advisory) { $warnings += '국내 권고가 수집되지 않았습니다.' }
if ($index.failed) { $warnings += "마지막 갱신에서 가져오지 못한 정보: $($index.failed)" }
$when = [datetime]::MinValue
if ([datetime]::TryParseExact($index.updated, 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$when)) {
    $age = [int][Math]::Floor(((Get-Date) - $when).TotalDays)
    if ($age -gt 7) { $warnings = @("취약점 DB가 ${age}일 전 것입니다. 최신 패키지를 다시 받아 주세요.") + $warnings }
}

New-Item -ItemType Directory -Force $OutDir | Out-Null
$base = "report-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$path = Join-Path $OutDir "$base.html"
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($path, (Get-Dashboard $result $env:COMPUTERNAME $warnings "$base-detail.html"), $utf8)
[IO.File]::WriteAllText((Join-Path $OutDir "$base-detail.html"), (Get-Detail $result $env:COMPUTERNAME "$base.html"), $utf8)

if ($JsonOut) {   # 시험용: 파이썬 결과와 대조
    $summary = @{ score = (Get-SecurityScore $result).score; programs = @(foreach ($p in $result.programs) {
                @{ name = $p.name; score = $p.score; status = $p.status; recommended = $p.recommended; findings = @(foreach ($f in $p.findings) { "$($f.id)|$($f.score)|$($f.fixed)" }) }
            })
    }
    [IO.File]::WriteAllText($JsonOut, $json.Serialize($summary), $utf8)
}

Write-Host ''
Write-Host '점검 결과'
$s = Get-SecurityScore $result
Write-Host "  보안 점수      : $($s.score)/100 ($(Get-Grade $s.score))  높을수록 안전"
Write-Host "  프로그램 취약점: -$([Math]::Min($s.programs, $ProgramMax))점"
Write-Host "  PC 보안 설정   : $(if ($s.checked) { "-$([Math]::Min($s.settings, $SettingMax))점" } else { '확인하지 못함' })"
Write-Host ''
Write-Host '저장 위치'
Write-Host "  요약과 조치: $path"
Write-Host "  상세 분석  : $(Join-Path $OutDir "$base-detail.html")"
if (-not $NoOpen) { Start-Process $path }
Wait-Exit
