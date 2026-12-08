# 접속 모드 설정

[README로 돌아가기](../README.md)

설정 파일은 실제 앱 데이터 폴더의 `access-mode.json`이다. UTF-8 JSON `version: 1`만 받으며 알 수 없는 속성·중복 속성·잘못된 버전·값은 적용 오류다. 실행 중 편집은 다음 재시작에 반영한다. 관리자 구성 화면은 요청 모드·실제 모드·현재 origin·재시작 필요·적용 실패를 읽기 전용으로 표시한다.

| 모드 | 수신과 기능 |
| --- | --- |
| `local` | `127.0.0.1:<HANKAN_PORT>` HTTP만. 최초 설정·복구·공개 확인에 사용한다. |
| `direct` + `https` | 내부 루프백과 명시 IP·포트의 PFX HTTPS. 로그인·가입·비밀번호 공유·PoW를 사용한다. |
| `direct` + `http` | 명시 IP·포트와 `allowHttp: true`가 모두 필요하다. 평문 경고가 표시되고 비밀번호 기능·공유 생성 POST는 403이다. |
| `tunnel` | 앱은 루프백만. AutoStart가 Ready 확인 후 Quick 또는 고정 커넥터 하나를 실행한다. |

HTTP는 파일·링크·입력 내용의 전송 기밀성과 무결성을 보장하지 않는다. 비밀번호 없는 공개·공유는 기존 유효성·만료·취소·무결성 검사를 유지한다. Secure·HttpOnly·SameSite=Lax 쿠키, CSRF, PoW를 HTTP용으로 완화하지 않으므로 브라우저나 antiforgery 제약으로 사용할 수 없는 HTTP 요청은 HTTPS에서 수행한다. 최초 설정의 로컬·일회용 코드 계약은 일반 HTTP 비밀번호 기능의 예외가 아니다.

| 필드 | 값과 제약 |
| --- | --- |
| `version`, `mode` | 정수 `1`; `local`, `direct`, `tunnel`. |
| `trustedProxyIps` | IP 리터럴 배열. 생략은 `[]`. CIDR·hostname·자동 탐색 없음. IPv4-mapped 주소는 정규화한다. |
| `direct.address`, `direct.port` | 필수 IP 리터럴과 1024~65535 정수. 기본값 없음. 내부 포트와 달라야 한다. `0.0.0.0`·`::`도 명시한 경우에만 사용한다. |
| `direct.transport`, `direct.allowHttp` | `https` 또는 `http`. HTTP는 명시적 `true`, HTTPS는 생략 또는 `false`. |
| `direct.pfxPath`, `direct.pfxPasswordFile` | HTTPS 필수 Windows 절대 PFX 경로와 데이터 폴더 기준 DPAPI 파일 참조. |
| `direct.redirectHttpPort` | HTTPS에서만 선택하는 별도 포트. 기본값 없음. 같은 IP에서 GET/HEAD를 지정 HTTPS 포트로 307, POST는 403. 내부·HTTPS 포트와 중복 금지. |
| `tunnel.tokenFile` | 생략/null은 Quick. 파일 참조가 있으면 고정 터널이며 누락·손상·빈 토큰은 오류다. |
| `tunnel.publicOrigin` | 고정 터널의 필수 `https://hostname` origin. 경로·query·fragment·userinfo 금지. Quick에는 지정하지 않는다. |

신규 기본값의 전체 예:

```json
{"version":1,"mode":"local","trustedProxyIps":[]}
```

설정·PFX·비밀은 `wwwroot` 밖에 둔다. symlink/reparse point와 넓은 읽기 ACL은 거부한다. 설정·PFX의 허용 주체는 실행 계정·SYSTEM·필요한 Administrators이고, `access-secrets` 디렉터리와 BLOB은 상속을 끈 실행 계정·SYSTEM만 허용한다. 데이터 폴더를 바꾸면 기존 설정·파일 키와 별개인 새 인스턴스를 선택하므로 운영 데이터와 시험 데이터를 혼용하지 않는다.

## 프록시와 HTTPS

local과 빈 신뢰 목록의 direct는 CF·XFF·Proto 헤더를 무시한다. direct의 지정 프록시와 tunnel의 명시 `127.0.0.1`만 단일 `CF-Connecting-IP` + 단일 `X-Forwarded-Proto: http|https`를 한 홉 반영한다. 지정 프록시는 브라우저가 보낸 두 헤더를 제거하고 검증한 값으로 덮어써야 한다. 누락·다중 값·comma 목록·손상 값은 400이다. 일반 X-Forwarded-For·Forwarded Host·Prefix를 선택하는 기능은 없다.

확정 IP는 요청 제한·로그인/공유 실패 집계·PoW에 공통 사용한다. 감사 행에 실제 IP나 모드 변경 사건을 추가하지 않는다. direct HTTP에서 Proto만 `https`로 전달해도 비밀번호 기능은 열리지 않는다. 비밀번호 허용 근거는 실제 TLS 또는 tunnel 모드의 검증된 HTTPS 전달이다.

직접 HTTPS 응답에만 앱이 `Strict-Transport-Security: max-age=3600`을 붙이며 includeSubDomains·preload는 없다. 명시한 리디렉션 포트만 연다. local·direct HTTP·tunnel에는 앱 HSTS·강제 리디렉션이 없다. IP·localhost의 HSTS 처리에는 브라우저 제약이 있다. Cloudflare의 HTTPS 리디렉션·HSTS는 공개 재승인 후 실제 설정과 응답을 따로 확인한다.

## 임시 Windows 인스턴스와 PFX HTTPS

아래는 운영 대상과 분리한 예다. 새 PowerShell 콘솔에서 저장소 루트로 이동한 뒤 시작한다. 파일 저장 폴더는 최초 설정에서 `$Files`를 입력한다.

```powershell
$Repo = (Get-Location).Path
$Data = Join-Path $env:TEMP 'hankan-eam-qa\data'
$Files = Join-Path $env:TEMP 'hankan-eam-qa\files'
New-Item -ItemType Directory -Path $Data, $Files -Force | Out-Null
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $Data /inheritance:r /grant:r ("*" + $sid + ":(OI)(CI)F") '*S-1-5-18:(OI)(CI)F'
$env:HANKAN_DATA_DIR = $Data
$env:HANKAN_PORT = '55180'
dotnet build .\src\HANKAN.Web\HANKAN.Web.csproj --tl:off
dotnet run --no-build --no-launch-profile --project .\src\HANKAN.Web\HANKAN.Web.csproj
```

`http://127.0.0.1:55180/Setup`에서 최초 설정을 끝내고 Ctrl+C로 중지한다. 자동 시작에서는 설정 코드를 로그에 남기지 않으므로 최초 설정은 이 수동 콘솔에서 진행한다.

아래는 시험용 자체 서명 인증서를 생성·내보내는 명령이다. 비밀번호는 두 보안 입력 창에 같은 값을 직접 입력한다. 인자·JSON·환경 변수에 원문을 넣지 않는다.

```powershell
$certificate = New-SelfSignedCertificate -Subject 'CN=localhost' `
    -TextExtension @('2.5.29.17={text}DNS=localhost&IPAddress=127.0.0.1') `
    -CertStoreLocation 'Cert:\CurrentUser\My' -KeyExportPolicy Exportable `
    -NotAfter (Get-Date).AddDays(7)
$password = Read-Host '시험 PFX 비밀번호' -AsSecureString
Export-PfxCertificate -Cert $certificate -FilePath (Join-Path $Data 'test.pfx') -Password $password | Out-Null
$password.Dispose()
.\scripts\set-hankan-access-secret.ps1 -Kind PfxPassword -DataDir $Data
@{
    version = 1
    mode = 'direct'
    trustedProxyIps = @()
    direct = @{
        address = '127.0.0.1'
        port = 55443
        transport = 'https'
        pfxPath = (Join-Path $Data 'test.pfx')
        pfxPasswordFile = 'access-secrets/pfx-password.dpapi'
    }
} | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Data 'access-mode.json') -Encoding UTF8
dotnet run --no-build --no-launch-profile --project .\src\HANKAN.Web\HANKAN.Web.csproj
```

`https://127.0.0.1:55443/`에서 로그인한다. 앱은 PFX 개인키·유효기간·복원 가능 여부를 검사하고 임시 키로 로드한다. 인증서 발급·도메인 이름·신뢰 체인·만료 전 교체는 운영자의 책임이다. 자체 서명 경고를 무시한 연결은 정상 신뢰 검증 통과가 아니다. 다른 LAN 기기 시험에는 실제 시험 LAN IP를 `direct.address`와 인증서 SAN에 넣고 해당 기기의 신뢰·이름·날짜·경고 결과를 기록한다. 별도 LAN 시간 합격값은 추가하지 않는다.

DPAPI 등록 결과는 `access-secrets/pfx-password.dpapi` 또는 `access-secrets/tunnel-token.dpapi`다. 같은 계정에서 재등록하면 복원 확인을 거친 뒤 기존 BLOB을 교체한다. 다른 계정·손상 BLOB은 복원하지 못한다. PFX·비밀번호 BLOB을 교체한 뒤 재시작해야 새 인증서를 사용한다. DPAPI는 디스크 저장 보호이며 실행 계정이나 관리자 진단 권한으로 프로세스 메모리·자식 환경을 읽는 공격까지 막지 않는다.

대화형 콘솔에서는 기존 보안 입력을 사용한다. SSH 비대화형 실행 등 표준 입력이 리디렉션된 경우에는 화면에 입력값을 표시하지 않고 첫 줄만 읽으며 CR/LF 줄 구분자를 제외한다. 앞뒤 공백은 보존하고 빈 고정 터널 토큰은 거부한다. 여러 줄 비밀은 지원하지 않는다. 접근 권한을 제한한 기존 원문 파일이 있다면 아래처럼 별도 PowerShell 프로세스로 전달한다. 원문을 명령 인자에 넣지 않으며 원문 파일의 접근 권한과 보관·삭제는 호출자가 관리한다.

```powershell
Get-Content -LiteralPath $SecretFile -Raw |
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\set-hankan-access-secret.ps1 -Kind TunnelToken -DataDir $Data
```

PFX 비밀번호도 같은 방식으로 `-Kind PfxPassword`를 사용한다.

## 명시 HTTP와 터널 설정 예

시험 HTTP는 HTTPS 설정 대신 다음 파일을 사용하고 재시작한다. 비밀번호 폼이 사라지고 직접 POST도 거부된다.

```json
{
  "version": 1,
  "mode": "direct",
  "trustedProxyIps": [],
  "direct": {"address": "127.0.0.1", "port": 55181, "transport": "http", "allowHttp": true}
}
```

Quick 설정에는 루프백 신뢰를 명시하고 토큰을 두지 않는다.

```json
{"version":1,"mode":"tunnel","trustedProxyIps":["127.0.0.1"]}
```

고정 터널은 같은 계정에서 `.\scripts\set-hankan-access-secret.ps1 -Kind TunnelToken -DataDir $Data`의 보안 입력이나 위 표준 입력 파이프로 등록한다. 아래 hostname은 문서용이며 실제 공개 시험에서는 소유자가 관리하는 origin으로 바꾼다.

```json
{
  "version": 1,
  "mode": "tunnel",
  "trustedProxyIps": ["127.0.0.1"],
  "tunnel": {
    "tokenFile": "access-secrets/tunnel-token.dpapi",
    "publicOrigin": "https://files.example.test"
  }
}
```

고정 커넥터는 `cloudflared tunnel run --url http://127.0.0.1:<내부 포트>`로 시작하며, 원점에는 앱이 수신하는 `-Port` 값을 사용한다. 토큰은 자식 `TUNNEL_TOKEN` 환경만 사용한다. 원문 argv·평문 토큰 파일·사용자/머신 환경으로 우회하지 않는다. 시작 전 설치본 `version`과 `tunnel run --help`에서 환경 전달 지원을 확인하고 지원하지 않으면 local로 남는다. stdout/stderr는 토큰 제거 후 연결 완료·Quick 주소만 허용하여 기록하며 원문 출력·명령 전체·예외 덤프를 남기지 않는다.

고정 연결 준비는 HTTP/2 등록 신호와 loopback metrics `/ready`로 판정한다. `publicOrigin`은 구성된 접속 주소이며 token의 hostname·원격 ingress·`http://127.0.0.1:<내부 포트>` 연결의 일치를 증명하지 않는다. 고정 모드는 Quick URL을 성공 조건으로 쓰거나 URL 파일에 기록하지 않는다.
