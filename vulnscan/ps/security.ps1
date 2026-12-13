# Windows 보안 설정 점검. 읽기만 하고 아무것도 바꾸지 않는다. 관리자 권한 없이 동작한다.
# PC-Check.ps1 이 불러 쓰고, 파이썬 점검(vulnscan/check.py)도 같은 내용을 실행한다.

# Windows 11 지원 종료일 (홈/프로, 엔터프라이즈/교육)
$WindowsEnd = @{
    22000 = @('2023-10-10', '2024-10-08'); 22621 = @('2024-10-08', '2025-10-14'); 22631 = @('2025-11-11', '2026-11-10')
    26100 = @('2026-10-13', '2027-10-12'); 26200 = @('2027-10-12', '2028-10-10')
}

# 누르면 바로 열리는 Windows 설정 화면. 여기 없는 항목은 바꾸는 곳을 글로만 안내한다.
$OpenPage = @{
    '백신 실시간 감시' = 'windowsdefender://threatsettings'; '백신 업데이트' = 'windowsdefender://threat'; '변조 방지' = 'windowsdefender://threatsettings'
    '원치 않는 앱 차단' = 'windowsdefender://appbrowser'; 'Windows 방화벽' = 'windowsdefender://network'; 'SmartScreen' = 'windowsdefender://appbrowser'
    '자리 비움 시 화면 잠금' = 'ms-settings:lockscreen'; 'Windows 버전 지원 기간' = 'ms-settings:windowsupdate'; '최근 업데이트 설치' = 'ms-settings:windowsupdate'
    '자동 업데이트' = 'ms-settings:windowsupdate'; 'USB 자동 실행' = 'ms-settings:autoplay'; '원격 데스크톱' = 'ms-settings:remotedesktop'
    '보안 부팅' = 'windowsdefender://devicesecurity'; '드라이브 암호화(C:)' = 'ms-settings:deviceencryption'; '메모리 무결성' = 'windowsdefender://coreisolation'
}

# 권장과 다를 때 무엇이 위험한지
$Why = @{
    '백신 실시간 감시' = '꺼져 있으면 악성 파일을 내려받거나 실행해도 막지 못합니다.'
    '백신 업데이트' = '오래된 백신은 새로 나온 악성코드를 알아보지 못합니다.'
    '변조 방지' = '꺼져 있으면 악성코드가 백신을 몰래 끄거나 설정을 바꿀 수 있습니다.'
    '원치 않는 앱 차단' = '광고 프로그램, 몰래 설치되는 프로그램이 걸러지지 않습니다.'
    'Windows 방화벽' = '꺼져 있으면 같은 네트워크나 인터넷에서 내 PC로 바로 접속을 시도할 수 있습니다.'
    '사용자 계정 컨트롤(UAC)' = '꺼져 있으면 프로그램이 확인 창 없이 관리자 권한으로 PC를 바꿀 수 있습니다.'
    'Guest 계정' = '암호 없이 누구나 PC에 로그인할 수 있습니다.'
    '자동 로그온' = 'PC를 켜기만 하면 누구나 내 파일과 로그인된 사이트를 볼 수 있습니다.'
    '암호 최소 길이' = '짧거나 빈 암호를 쓸 수 있어, 추측이나 대입 공격에 쉽게 뚫립니다.'
    '로그인 실패 시 계정 잠금' = '암호를 몇 번이든 시도할 수 있어 결국 맞힐 수 있습니다.'
    '자리 비움 시 화면 잠금' = '자리를 비운 사이 다른 사람이 PC를 그대로 쓸 수 있습니다.'
    'Windows 버전 지원 기간' = '지원이 끝난 버전은 새 보안 구멍이 발견되어도 고쳐 주지 않습니다.'
    '최근 업데이트 설치' = '이미 알려진 보안 구멍이 그대로 남아 공격 대상이 됩니다.'
    '자동 업데이트' = '보안 수정이 제때 설치되지 않습니다.'
    'SmartScreen' = '악성으로 알려진 파일이나 사이트를 열 때 경고가 뜨지 않습니다.'
    'USB 자동 실행' = '악성코드가 든 USB를 꽂기만 해도 실행될 수 있습니다.'
    '파일 확장명 표시' = '사진처럼 보이는 실행 파일(사진.jpg.exe)을 문서로 착각해 열 수 있습니다.'
    '원격 데스크톱' = '켜 두면 밖에서 암호를 알아내 내 PC를 직접 조작하려는 공격을 받을 수 있습니다.'
    '원격 지원' = '도움을 가장한 사람에게 화면과 조작 권한을 넘기게 될 수 있습니다.'
    'SMBv1 프로토콜' = '오래된 파일 공유 방식으로, 랜섬웨어(워너크라이)가 퍼진 통로입니다.'
    '공유 폴더' = '같은 네트워크의 다른 사람이 폴더 안의 파일을 보거나 바꿀 수 있습니다.'
    '보안 부팅' = '꺼져 있으면 Windows보다 먼저 실행되는 악성코드를 막지 못합니다.'
    '드라이브 암호화(C:)' = 'PC를 잃어버리면 디스크를 떼어 안의 파일을 그대로 읽을 수 있습니다.'
    '메모리 무결성' = '악성 드라이버가 Windows 핵심 영역에 끼어들 수 있습니다.'
}

function Get-RegValue($path, $name) {
    $item = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return $item.$name
}
function New-Check($group, $name, $level, $recommend, $fix, [scriptblock]$test) {
    $current = '확인 불가'; $ok = $null
    try {
        $r = & $test
        if ($null -ne $r) { $current = [string]$r[0]; $ok = $r[1] }
    }
    catch { }
    return @{ group = $group; name = $name; level = $level; recommend = $recommend; current = $current; ok = $ok; fix = $fix; open = [string]$OpenPage[$name]; why = [string]$Why[$name]; manual = $false }
}
# net accounts 의 값. 화면 언어가 달라도 줄 순서는 같다(3: 최소 암호 길이, 5: 잠금 기준). 숫자가 아니면 0.
function Get-AccountPolicy([int]$line) {
    $values = @(& "$env:SystemRoot\System32\net.exe" accounts 2>$null | Where-Object { $_ -match '[:：]' } | ForEach-Object { ($_ -split '[:：]')[-1].Trim() })
    if ($values.Count -le 5) { return $null }
    $n = 0
    [void][int]::TryParse($values[$line], [ref]$n)
    return $n
}
function Get-OtherAntivirus {
    @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
            Where-Object { $_.displayName -notmatch 'Defender' -and (($_.productState -shr 12) -band 0xF) -eq 1 })
}

function Get-SecurityResult {
    $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    $other = @(); try { $other = @(Get-OtherAntivirus) } catch { }
    $defender = [bool]($mp -and $mp.RealTimeProtectionEnabled)

    $items = @(
        New-Check '악성코드 방어' '백신 실시간 감시' '상' '켜짐' '설정 > 개인 정보 및 보안 > Windows 보안 > 바이러스 및 위협 방지' {
            if ($defender) { '켜짐 (Microsoft Defender)', $true }
            elseif ($other.Count) { "켜짐 ($($other[0].displayName))", $true }
            elseif ($mp) { '꺼짐', $false }
        }
        New-Check '악성코드 방어' '백신 업데이트' '상' '7일 이내' 'Windows 보안 > 바이러스 및 위협 방지 > 보호 업데이트 > 업데이트 확인' {
            if ($defender) { "$($mp.AntivirusSignatureAge)일 전", ($mp.AntivirusSignatureAge -le 7) }
            elseif ($other.Count) { if ((($other[0].productState) -band 0xF0) -eq 0) { '최신', $true } else { '오래됨', $false } }
        }
        New-Check '악성코드 방어' '변조 방지' '중' '켜짐' 'Windows 보안 > 바이러스 및 위협 방지 > 설정 관리 > 변조 방지' {
            if ($defender) { if ($mp.IsTamperProtected) { '켜짐', $true } else { '꺼짐', $false } }
        }
        New-Check '악성코드 방어' '원치 않는 앱 차단' '중' '켜짐' 'Windows 보안 > 앱 및 브라우저 컨트롤 > 평판 기반 보호 설정' {
            if ($defender) { switch ((Get-MpPreference -ErrorAction Stop).PUAProtection) { 1 { '켜짐', $true } 2 { '감사만 함', $false } 0 { '꺼짐', $false } } }
        }
        New-Check '네트워크' 'Windows 방화벽' '상' '모든 프로필 켜짐' 'Windows 보안 > 방화벽 및 네트워크 보호' {
            $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { [string]$_.Enabled -ne 'True' })
            if ($off.Count) { "꺼진 프로필: $(($off | ForEach-Object { $_.Name }) -join ', ')", $false } else { '모든 프로필 켜짐', $true }
        }
        New-Check '계정' '사용자 계정 컨트롤(UAC)' '상' '켜짐' '시작 단추를 누르고 ''사용자 계정 컨트롤'' 검색 > 막대를 위에서 두 번째(기본값) 이상으로 올리고 확인' {
            $on = Get-RegValue $policy 'EnableLUA'
            if ($null -ne $on) {
                if ($on -ne 1) { '꺼짐', $false } elseif ((Get-RegValue $policy 'ConsentPromptBehaviorAdmin') -eq 0) { '알림 안 함', $false } else { '켜짐', $true }
            }
        }
        New-Check '계정' 'Guest 계정' '상' '사용 안 함' '시작에서 ''컴퓨터 관리'' 검색 > 로컬 사용자 및 그룹 > 사용자 > Guest를 두 번 눌러 ''계정 사용 안 함'' 체크' {
            $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }
            if ($guest) { if ($guest.Enabled) { '사용 중', $false } else { '사용 안 함', $true } }
        }
        New-Check '계정' '자동 로그온' '상' '사용 안 함' '시작에서 ''netplwiz'' 검색 > ''사용자 이름과 암호를 입력해야 함'' 체크 > 확인' {
            if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon') -eq '1') { '사용 중', $false } else { '사용 안 함', $true }
        }
        New-Check '계정' '암호 최소 길이' '중' '8자 이상' '시작에서 ''로컬 보안 정책'' 검색 > 계정 정책 > 암호 정책 > 최소 암호 길이를 8로 설정' {
            $n = Get-AccountPolicy 3
            if ($null -ne $n) { "${n}자", ($n -ge 8) }
        }
        New-Check '계정' '로그인 실패 시 계정 잠금' '중' '10회 이하' '시작에서 ''로컬 보안 정책'' 검색 > 계정 정책 > 계정 잠금 정책 > 계정 잠금 임계값을 10으로 설정' {
            $n = Get-AccountPolicy 5
            if ($null -ne $n) { if ($n -lt 1) { '잠그지 않음', $false } else { "${n}회", ($n -le 10) } }
        }
        New-Check '계정' '자리 비움 시 화면 잠금' '중' '10분 이내, 암호 확인' '설정 > 개인 설정 > 잠금 화면 > 화면 보호기 > 보호기를 고르고 대기 10분, ''다시 시작할 때 로그온 화면 표시'' 체크' {
            $sec = Get-RegValue $policy 'InactivityTimeoutSecs'
            if ($sec -ge 1 -and $sec -le 600) { "$([Math]::Ceiling($sec / 60))분 뒤 잠금", $true }
            else {
                $d = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
                if (-not (Test-Path -LiteralPath $d)) { $d = 'HKCU:\Control Panel\Desktop' }
                $time = [int](Get-RegValue $d 'ScreenSaveTimeOut')
                if ((Get-RegValue $d 'ScreenSaveActive') -ne '1' -or -not (Get-RegValue $d 'SCRNSAVE.EXE')) { '화면 보호기 없음', $false }
                elseif ((Get-RegValue $d 'ScreenSaverIsSecure') -ne '1') { '해제할 때 암호를 묻지 않음', $false }
                else { "$([Math]::Ceiling($time / 60))분 뒤 잠금", ($time -ge 1 -and $time -le 600) }
            }
        }
        New-Check '업데이트' 'Windows 버전 지원 기간' '상' '지원 중인 버전' '설정 > Windows 업데이트에서 새 버전으로 올리기' {
            $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
            $build = [int]$v.CurrentBuildNumber
            $name = if ($build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
            $label = "$name $($v.DisplayVersion) (빌드 $build)"
            if ($v.EditionID -match 'EnterpriseS|LTSC') { return }
            if ($build -lt 22000) { "$label, 2025-10-14 지원 종료", $false }
            elseif ($WindowsEnd.ContainsKey($build)) {
                $end = $WindowsEnd[$build][[int]($v.EditionID -match 'Enterprise|Education')]
                if ((Get-Date) -gt ([datetime]$end).AddDays(1)) { "$label, $end 지원 종료", $false } else { "$label, $end 까지 지원", $true }
            }
            elseif ($build -gt 26200) { $label, $true }
        }
        New-Check '업데이트' '최근 업데이트 설치' '상' '45일 이내' '설정 > Windows 업데이트 > 업데이트 확인' {
            $last = $null
            try { $last = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate } catch { }
            if (-not $last -or $last.Year -lt 2000) { $last = (Get-HotFix -ErrorAction Stop | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1).InstalledOn }
            if ($last) { $days = [Math]::Max(0, [int][Math]::Floor(((Get-Date) - $last).TotalDays)); "${days}일 전", ($days -le 45) }
        }
        New-Check '업데이트' '자동 업데이트' '상' '켜짐' '설정 > Windows 업데이트 > 업데이트 일시 중지 해제' {
            $pause = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime'
            if ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate') -eq 1) { '정책으로 꺼짐', $false }
            elseif ($pause -and [datetime]$pause -gt (Get-Date)) { '일시 중지됨', $false }
            else { '켜짐', $true }
        }
        New-Check '앱 실행' 'SmartScreen' '상' '켜짐' 'Windows 보안 > 앱 및 브라우저 컨트롤 > 평판 기반 보호 설정' {
            if ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen') -eq 0 -or
                (Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled') -eq 'Off') { '꺼짐', $false } else { '켜짐', $true }
        }
        New-Check '앱 실행' 'USB 자동 실행' '중' '사용 안 함' '설정 > Bluetooth 및 장치 > 자동 실행' {
            $all = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
            if ((Get-RegValue "HKLM:\$all" 'NoDriveTypeAutoRun') -eq 255 -or (Get-RegValue "HKCU:\$all" 'NoDriveTypeAutoRun') -eq 255 -or
                (Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay') -eq 1) { '사용 안 함', $true } else { '사용 중', $false }
        }
        New-Check '앱 실행' '파일 확장명 표시' '하' '표시' '파일 탐색기를 열고 보기 > 표시 > ''파일 확장명'' 체크' {
            if ((Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt') -eq 0) { '표시', $true } else { '숨김', $false }
        }
        New-Check '원격·공유' '원격 데스크톱' '중' '사용 안 함' '설정 > 시스템 > 원격 데스크톱' {
            $deny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
            if ($null -ne $deny) { if ($deny -eq 1) { '사용 안 함', $true } else { '사용 중', $false } }
        }
        New-Check '원격·공유' '원격 지원' '하' '사용 안 함' '시작에서 ''원격 지원'' 검색 > ''이 컴퓨터에 대한 원격 지원 연결 허용'' 체크 해제' {
            $help = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
            if ($null -ne $help) { if ($help -eq 0) { '사용 안 함', $true } else { '허용', $false } }
        }
        New-Check '원격·공유' 'SMBv1 프로토콜' '상' '사용 안 함' '시작에서 ''Windows 기능 켜기/끄기'' 검색 > ''SMB 1.0/CIFS 파일 공유 지원'' 체크 해제' {
            $start = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
            if (($null -ne $start -and $start -ne 4) -or (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1') -eq 1) { '사용 중', $false } else { '사용 안 함', $true }
        }
        New-Check '원격·공유' '공유 폴더' '중' '없음' '시작에서 ''컴퓨터 관리'' 검색 > 공유 폴더 > 공유 > 해당 폴더를 오른쪽 단추로 눌러 ''공유 중지''' {
            $shares = @(Get-CimInstance Win32_Share -ErrorAction Stop | Where-Object { $_.Type -eq 0 -and $_.Name -notlike '*$' })
            if ($shares.Count) { "$($shares.Count)개: $(($shares | ForEach-Object { $_.Name }) -join ', ')", $false } else { '없음', $true }
        }
        New-Check '기기 보호' '보안 부팅' '중' '켜짐' '설정 > 시스템 > 복구 > 고급 시작 옵션 ''지금 다시 시작'' > 문제 해결 > 고급 옵션 > UEFI 펌웨어 설정에서 Secure Boot 켜기' {
            $on = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
            if ($null -ne $on) { if ($on -eq 1) { '켜짐', $true } else { '꺼짐', $false } }
        }
        New-Check '기기 보호' '드라이브 암호화(C:)' '중' '켜짐' '설정 > 개인 정보 및 보안 > 장치 암호화 (또는 BitLocker 관리)' {
            $state = (New-Object -ComObject Shell.Application).NameSpace('C:\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
            if ($state -eq 1) { '켜짐', $true } elseif ($state -eq 3) { '암호화하는 중', $true } elseif ($state -eq 2) { '꺼짐', $false }
        }
        New-Check '기기 보호' '메모리 무결성' '하' '켜짐' 'Windows 보안 > 장치 보안 > 코어 격리' {
            if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled') -eq 1) { '켜짐', $true } else { '꺼짐', $false }
        }
    )

    # Home 에디션에는 계정 정책을 정하는 화면이 없다. 고칠 방법이 없는 항목은 감점하지 않고 직접 확인하도록 안내한다.
    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'EditionID') -like 'Core*') {
        $homeFix = @{
            '암호 최소 길이' = '설정 > 계정 > 로그인 옵션 > 암호 > 변경에서 8자 이상의 암호를 쓰세요. Windows Home에는 최소 길이를 강제하는 화면이 없습니다.'
            '로그인 실패 시 계정 잠금' = '설정 > 계정 > 로그인 옵션에서 PIN 또는 Windows Hello를 쓰세요. Windows Home에는 잠금 횟수를 정하는 화면이 없습니다.'
        }
        foreach ($i in $items) {
            if ($i.ok -eq $false -and $homeFix.ContainsKey($i.name)) {
                $i.ok = $null; $i.manual = $true; $i.fix = $homeFix[$i.name]; $i.open = 'ms-settings:signinoptions'
            }
        }
    }
    return @{ items = $items }
}
