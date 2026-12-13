# PC 보안 점검

설치된 프로그램 가운데 **지금 업데이트해야 할 것**과 **권장 버전**을 알려줍니다.

## 일반 사용자

1. 웹페이지에서 `PC-Check.zip`을 내려받아 압축을 모두 풉니다.
2. `PC보안점검.exe`를 더블클릭합니다. 바로 점검하고 결과 대시보드가 열립니다.

설치 목록은 PC 밖으로 보내지 않습니다.

> **서명 없는 exe는 차단될 수 있습니다.** Windows 애플리케이션 제어(Smart App Control 등)가 켜진 PC에서는
> 실행이 막힙니다. 여러 사람에게 배포하려면 코드 서명 인증서로 exe에 서명해야 합니다.

## 운영자

Python 3.11 이상이 필요합니다. exe를 만들 때만 `pyinstaller`가 추가로 필요합니다.

```powershell
python -m vulnscan update
```

```powershell
python -m vulnscan site --url https://내계정.github.io/저장소이름
```

```powershell
python -m vulnscan web
```

| 명령 | 하는 일 |
|---|---|
| `update` | 전체 취약점 DB(`data/vuln.db`, 약 450MB)를 수집·갱신. `--kisa-pages 100`으로 국내 권고를 더 수집 |
| `site --url 주소` | exe, ZIP, 정적 웹사이트, 갱신용 DB를 `site/`에 만듦 |
| `package --url 주소` | ZIP만 다시 만듦 |
| `web` | `site/`를 이 PC에서 미리 보기 (`http://127.0.0.1:8765`) |
| `scan` / `gui` | 이 PC 점검 (개발·확인용) |

- 배포 DB에 담을 소프트웨어는 `vulnscan/common.py`, 설치 이름과 CVE 제품명의 연결은 `vulnscan/match.py`의 `ALIASES`, 웹에서 고르는 프로그램은 `vulnscan/site.py`의 `PROGRAMS`에서 관리합니다.
- KISA 권고는 제목·링크·영향 버전 표만 화면에 씁니다. 공개 서비스 전에 각 출처의 이용 조건을 확인하세요.

## 정적 웹 배포

`site/` 폴더는 서버 프로그램 없이 파일만 올리면 동작합니다(약 60MB, 가장 큰 파일 18MB).

### GitHub Pages로 매일 자동 갱신

1. GitHub에 저장소를 만들고 이 폴더를 올립니다. `data/`, `dist/`, `site/`는 `.gitignore`에 있어 올라가지 않습니다.
2. 저장소 **Settings > Pages > Source**를 `GitHub Actions`로 바꿉니다.
3. **Settings > Secrets and variables > Actions > Variables**에 `SITE_URL`(예: `https://내계정.github.io/저장소이름`)을 만듭니다.
4. **Actions > publish > Run workflow**를 누릅니다. 이후에는 매일 05:00에 실행됩니다.

첫 실행은 전체 DB를 새로 모으므로 오래 걸립니다. GitHub의 서버에서 KISA 보호나라에 접속되는지는 아직 확인하지 않았습니다.
실행 기록에서 실패한 출처가 있는지 확인하세요.

### 직접 올리기

`site` 명령을 실행한 뒤 `site/` 폴더 전체를 웹 서버나 Cloudflare Pages(파일당 25MB 제한), Netlify에 올립니다.

## exe의 DB 자동 갱신

`--url`로 만든 ZIP에는 `update_url.txt`가 들어 있습니다. exe는 실행할 때 `주소/db/manifest.json`을 확인하고,
더 새로운 DB가 있으면 내려받아 SHA-256과 DB 상태를 검사한 뒤 바꿉니다. 실패하면 가진 DB로 점검합니다.

- https 주소만 받습니다.
- SHA-256은 전송 중 손상을 잡아낼 뿐, 배포 사이트 자체가 해킹되는 것은 막지 못합니다. 배포 계정에 2단계 인증을 켜세요.
- exe 프로그램 자체는 갱신하지 않습니다. DB만 갱신합니다.

## 보안

- 점검 도구는 설치 목록을 읽기만 하고 밖으로 보내지 않습니다. 리포트(`reports/`)에는 PC 이름과 설치 목록이 담기므로 공유할 때 주의하세요.
- 자동 갱신은 https만 따라가며, 받은 DB는 SHA-256, 구조(표와 색인만 허용), 손상 여부를 검사한 뒤 교체합니다.
- 필수 출처(NVD, CISA KEV) 수집에 실패하거나 건수가 지나치게 적으면 배포하지 않고 이전 사이트를 유지합니다.
- 배포 작업은 외부 액션을 커밋 SHA로, 빌드 도구를 해시로 고정하고, 배포 권한은 마지막 단계에만 줍니다.
- 남은 위험: exe에 코드 서명이 없고, GitHub 계정이 탈취되면 배포물 전체가 바뀔 수 있습니다. **계정에 2단계 인증을 켜세요.**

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

화면 디자인은 Anthropic의 [frontend-design](https://github.com/anthropics/skills/tree/main/skills/frontend-design) 지침을 따랐습니다. 글꼴은 Microsoft GothicNeo가 설치된 PC에서 그 글꼴로, 없으면 맑은 고딕으로 보입니다.
