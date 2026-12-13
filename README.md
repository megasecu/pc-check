# PC 보안 점검

설치된 프로그램 가운데 **지금 업데이트해야 할 것**과 권장 버전을 알려주고, **Windows 보안 설정**을 권장값과 비교합니다. 결과는 100점에서 문제만큼 빼는 **보안 점수** 하나로 보여줍니다(프로그램 최대 60점, 설정 최대 40점).

## 일반 사용자

1. 웹페이지에서 `PC-Check.zip`을 내려받아 압축을 모두 풉니다.
2. 풀린 폴더의 `점검 시작`(.cmd)을 두 번 누릅니다. Windows 경고 창이 뜨면 '실행'을 누릅니다. 따로 설치할 것은 없습니다(Windows에 기본으로 있는 PowerShell 5.1).
3. `점검을 시작하겠습니까?`에 `Y`를 입력합니다.
4. `점검 결과` 폴더에 보고서 두 쪽(요약과 조치, 상세 분석)이 HTML로 생깁니다. `Enter`를 누르면 종료합니다.

설치 목록과 설정은 PC 밖으로 보내지 않습니다. 설정은 읽기만 하고 바꾸지 않습니다.

> 회사 PC처럼 스크립트 실행이 정책으로 막힌 곳에서는 관리자에게 문의하세요.

### 보안 설정 점검 항목

백신(실시간 감시, 업데이트, 변조 방지, 원치 않는 앱 차단), 방화벽, 계정(UAC, Guest, 자동 로그온, 암호 길이, 잠금, 화면 잠금),
업데이트(지원 기간, 최근 설치, 자동 업데이트), SmartScreen, USB 자동 실행, 파일 확장명, 원격 데스크톱·지원, SMBv1, 공유 폴더,
보안 부팅, 드라이브 암호화, 메모리 무결성. 항목과 권장값은 `vulnscan/ps/security.ps1` 한 곳에서 관리합니다.
Windows 지원 종료일은 이 파일에 적혀 있으므로 새 버전이 나오면 고쳐야 합니다.

## 운영자

Python 3.11 이상이 필요합니다. 추가 패키지는 없습니다.

```powershell
python -m vulnscan update
```

연도 파일을 하나씩 받아 저장하므로, 중간에 끊기면 다시 실행해 이어받습니다. 나눠 받을 수도 있습니다. 2002년부터 올해까지 모두 모이기 전에는 사이트를 만들지 않습니다.

```powershell
python -m vulnscan update --only nvd --years 2002-2010
```

```powershell
python -m vulnscan site
```

```powershell
python -m vulnscan web
```

| 명령 | 하는 일 |
|---|---|
| `update` | 전체 취약점 DB(`data/vuln.db`, 약 450MB)를 수집·갱신. `--kisa-pages 100`으로 국내 권고를 더 수집 |
| `site` | ZIP과 정적 웹사이트를 `site/`에 만듦 |
| `package` | ZIP(`dist/PC-Check.zip`)만 다시 만듦 |
| `web` | `site/`를 이 PC에서 미리 보기 (`http://127.0.0.1:8765`) |
| `scan` | 이 PC 점검 (개발용. 사용자에게는 `PC-Check.ps1`만 배포) |

- 배포 DB에 담을 소프트웨어는 `vulnscan/common.py`, 설치 이름과 CVE 제품명의 연결은 `vulnscan/match.py`의 `ALIASES`, 웹에서 고르는 프로그램은 `vulnscan/site.py`의 `PROGRAMS`에서 관리합니다.
- KISA 권고는 제목·링크·영향 버전 표만 화면에 씁니다. 공개 서비스 전에 각 출처의 이용 조건을 확인하세요.

## 정적 웹 배포

`site/` 폴더는 서버 프로그램 없이 파일만 올리면 동작합니다(약 45MB).

### GitHub Pages로 매일 자동 갱신

1. GitHub에 저장소를 만들고 이 폴더를 올립니다. `data/`, `dist/`, `site/`는 `.gitignore`에 있어 올라가지 않습니다.
2. 저장소 **Settings > Pages > Source**를 `GitHub Actions`로 바꿉니다.
3. **Actions > publish > Run workflow**를 누릅니다. 이후에는 매일 05:00에 실행됩니다.

첫 실행은 전체 DB를 새로 모으므로 오래 걸립니다. GitHub의 서버에서 KISA 보호나라에 접속되는지는 아직 확인하지 않았습니다.
실행 기록에서 실패한 출처가 있는지 확인하세요.

### 직접 올리기

`site` 명령을 실행한 뒤 `site/` 폴더 전체를 웹 서버나 Cloudflare Pages(파일당 25MB 제한), Netlify에 올립니다.

## 보안

- 점검 도구는 설치 목록을 읽기만 하고 밖으로 보내지 않습니다. 리포트(`점검 결과` 폴더)에는 PC 이름과 설치 목록이 담기므로 공유할 때 주의하세요.
- 점검 스크립트는 인터넷에 접속하지 않습니다. 새 취약점 정보는 ZIP을 다시 받아야 반영됩니다.
- 필수 출처(NVD, CISA KEV) 수집에 실패하거나 건수가 지나치게 적으면 배포하지 않고 이전 사이트를 유지합니다.
- 배포 작업은 외부 액션을 커밋 SHA로 고정하고, 배포 권한은 마지막 단계에만 줍니다.
- 남은 위험: 스크립트에 코드 서명이 없고, GitHub 계정이 탈취되면 배포물 전체가 바뀔 수 있습니다. **계정에 2단계 인증을 켜세요.**

## 데이터 출처

NVD(CVE·CVSS·영향 제품), CISA KEV(실제 악용), KISA 보호나라(국내 권고), Microsoft Security Response Center·CERT/CC(국외 권고).
KNVD 포털과 국가사이버안보센터(NCSC)는 포함하지 않습니다.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## 점검 범위

취약점 정보와 이름·버전이 연결되는 프로그램만 결과에 나옵니다. 결과에 없다고 안전이 보장되는 것은 아닙니다.
Windows 업데이트(KB), 스토어 앱, 설치 없이 실행하는 프로그램은 점검하지 않습니다.

## 테스트

```powershell
python -m unittest discover -s tests -t .
```

화면 디자인은 [ui-ux-pro-max](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill), [frontend-design](https://github.com/anthropics/skills/tree/main/skills/frontend-design), [Hallmark](https://github.com/Nutlope/hallmark), [Impeccable](https://github.com/pbakaus/impeccable)의 지침을 차례로 적용했고, 문장은 [im-not-ai](https://github.com/epoko77-ai/im-not-ai)의 규칙으로 다듬었습니다. 글꼴은 Microsoft GothicNeo가 설치된 PC에서 그 글꼴로, 없으면 맑은 고딕으로 보입니다.

## 단말 기준 정리본

`python -m vulnscan export` 를 실행하면 `dist/pc-vuln-db.zip` 이 만들어집니다. 프로그램 × CVE 한 줄로 정리한 SQLite 와 엑셀용 CSV, 설명서가 들어 있습니다. 서버·네트워크 장비 항목은 담지 않습니다.
