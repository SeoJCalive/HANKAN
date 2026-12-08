# BILAB 로그온 시 설정 모드 자동 시작

[README로 돌아가기](../README.md) · 아래 예의 `$Repo`·`$Data`는 [접속 모드 설정](access-mode.md#임시-windows-인스턴스와-pfx-https)의 임시 인스턴스 예에서 정한 값이다.

운영 PC에서 BILAB으로 대화형 로그인한 상태로 등록·실행한다. 예약 작업은 해당 계정의 `Interactive` 로그온과 사용자 로그온 트리거를 사용한다. 기존 파일의 CurrentUser DPAPI 키를 사용하므로 같은 Windows 계정을 유지한다. Windows 서비스나 암호 저장은 사용하지 않으며, 로그온 전에는 실행되지 않는다.

등록 전 수동 최초 설정과 빌드를 끝낸다. local/direct에는 cloudflared·빈 설정·metrics 포트가 필요 없다. tunnel만 설치본과 전용 빈 `cloudflared-empty.yml`(`{}` 또는 빈 파일), HTTP/2, no-autoupdate, 루프백 metrics를 사용한다. 사용자 `.cloudflared` 설정은 수정하지 않는다.

```powershell
.\scripts\register-hankan-task.ps1 -RepoPath $Repo -DataDir $Data `
    -Port 55180 -MetricsPort 55196 -UrlFile (Join-Path $Data 'quick-url.txt') -TaskName 'HANKAN-EAM-QA'
```

새 작업은 **Disabled·동일 계정 Interactive·Limited·IgnoreNew**로 등록되며 `-UseAccessModeFile`을 전달한다. 새 일반 실행의 파일 없음은 local이다. 같은 여섯 인자를 사용하는 기존 예약 작업의 옛 호출에만, 파일과 `access-mode.initialized`가 모두 없을 때 토큰 없는 tunnel 설정을 한 번 저장한다. 명시 파일이 항상 우선하며 명시 파일을 읽거나 계승한 표식이 남으면 파일을 삭제해도 Quick을 다시 만들지 않는다. 기존 작업의 활성 상태는 이 계승에서 바꾸지 않는다.

```powershell
Get-ScheduledTask -TaskName 'HANKAN-EAM-QA' | Format-List Principal,Triggers,Settings,State
 local/direct 임시 시험에서만 선택적으로 실행한다. tunnel은 공개 재승인 또는 시험 대역이 필요하다.
Enable-ScheduledTask -TaskName 'HANKAN-EAM-QA'
Start-ScheduledTask -TaskName 'HANKAN-EAM-QA'
Get-Content (Join-Path $Data 'autostart.log') -Tail 10
Disable-ScheduledTask -TaskName 'HANKAN-EAM-QA'
```

비활성화는 다음 로그온 실행을 막으며 **현재 실행은 계속된다**. 즉시 중지는 `Stop-ScheduledTask`다. 서버 준비는 `/Login`의 200/302가 아니라 내부 `/_local/startup` 응답의 Ready·이번 자식 PID·비밀 없는 실행 정책과 실행별 식별자로 확인한다. 미설정·복구·재시작 필요·적용 실패는 터널을 호출하지 않는다.

URL 파일에는 이번 실행의 `https://...trycloudflare.com` 임시 주소가 들어간다. 터널 재시작 때 주소가 바뀌므로 새 주소에서 공유 URL을 다시 복사한다. 주소 발급과 외부 HTTPS 도달은 별도로 확인한다. URL은 해당 실행이 살아 있는 동안만 유효하며, 강제 종료를 포함해 실행이 끝나면 URL 파일을 삭제한다.

두 스크립트는 기존 여섯 매개변수를 보존한다. 아래 기본값은 기존 등록 호환용이며 시험에서는 위 예처럼 모두 분리한다.

| 매개변수 | 기본값 |
| --- | --- |
| `-RepoPath` | `C:\Users\BILAB\LinuxWorkspace\HANKAN` |
| `-DataDir` | `D:\HANKAN\data` |
| `-Port` | `5180` (`HANKAN_PORT` 환경값 대신 지정값 사용) |
| `-MetricsPort` | `5196` |
| `-UrlFile` | `D:\HANKAN\tunnel-url.txt` |
| `-TaskName` | `HANKAN-AutoStart` |

별도 데이터 폴더를 지정하면 서버 로그도 그 폴더의 `server.log`에 쓴다. 시험 시에는 여섯 값을 모두 운영용과 분리한다. 시작 스크립트를 직접 실행할 때도 전용 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\start-hankan-tunnel.ps1 ...` 프로세스를 사용한다.

시작 스크립트에는 `-UseAccessModeFile`, 시험 대역용 `-CloudflaredPath`, 전용 설정 폴더용 `-TunnelHome`도 있다. 직접 실행은 전용 `powershell.exe` 프로세스에서 한다. `Stop-ScheduledTask`·강제 종료 시 Job Object는 이번 실행의 자식만 정리한다. 이전 실행의 URL을 재사용하지 않으며 종료 watcher도 이번 URL의 소유 표식을 확인한다.

```powershell
Disable-ScheduledTask -TaskName 'HANKAN-EAM-QA'
Stop-ScheduledTask -TaskName 'HANKAN-EAM-QA'
 수동 local 복귀: 기존 데이터·키는 보존하고 선택 파일만 바꾼다.
'{"version":1,"mode":"local","trustedProxyIps":[]}' |
    Set-Content (Join-Path $Data 'access-mode.json') -Encoding UTF8
dotnet run --no-build --no-launch-profile --project .\src\HANKAN.Web\HANKAN.Web.csproj
```

설정·PFX·DPAPI·직접 바인딩 실패는 부분 리스너를 닫고 새 local 호스트만 시작한다. tunnel 실행·연결 실패는 이번 터널과 앱을 중지한 뒤 새 식별자의 local 앱을 다시 시작하여 계속 감독한다. 토큰 실패를 Quick으로 대체하지 않는다. 내부 포트도 점유되면 다른 포트 선택이나 기존 PID 종료 없이 이번 실행만 끝낸다. 설정 파일은 보존하므로 수정 후 재시작한다.
