# 한칸 (HANKAN)

**HAN:KAN**은 Windows PC의 폴더를 웹 기반 파일 저장·공유 공간으로 사용하는 학교 프로젝트다. 관리자가 저장 위치와 전체 용량 한도를 정하고 사용자 권한을 승인하면, 승인된 사용자는 `VIEWER` 또는 `OWNER` 권한으로 공용 폴더의 파일을 이용한다. 파일은 링크로 공유하거나 관리자가 공개 목록에 게시할 수 있다.

> 아래 화면은 격리 Windows 인스턴스에서 합성 데이터로 촬영했다.

<p align="center"><img src="docs/images/files.png" alt="관리자 파일 목록" width="820"></p>
<p align="center"><sub>관리자 파일 목록 — 공용 저장소의 폴더·파일 목록, 새 폴더·파일 업로드 작업과 저장소 사용량을 함께 표시한다.</sub></p>

<table>
<tr>
<td width="50%"><img src="docs/images/share-dialog.png" alt="공유 만들기 대화상자"></td>
<td width="50%"><img src="docs/images/audit.png" alt="관리자 감사 기록"></td>
</tr>
<tr>
<td><sub>공유 만들기 대화상자 — 공유 방식(링크 전용/공개 목록), 만료 시각, 선택 비밀번호를 지정해 공유를 만든다.</sub></td>
<td><sub>감사 기록(<code>/Admin/Audit</code>) — 보존 체인 검증 결과(<code>OK</code>)와 최근 사건 목록을 표시한다.</sub></td>
</tr>
</table>

## 무엇을 하는지

| 항목 | 내용 |
| --- | --- |
| 계정·권한 | 관리자가 저장 위치와 전체 용량 한도를 정하고, 가입 계정의 `VIEWER`·`OWNER` 권한을 승인한다. 승인된 사용자는 공용 폴더 탐색과 파일·ZIP 다운로드를, 관리자·`OWNER`는 폴더 생성·업로드·이름 변경·이동·삭제를 수행한다. |
| 파일 공유 | 파일을 링크로 공유하거나 관리자가 공개 목록에 게시한다. 공유 만료·취소, 변조 감지, 선택 비밀번호를 지원한다. |
| 저장 암호화·키 보호 | 업로드 파일은 `AES-256-GCM`으로 암호화해 저장하고, 키는 Windows DPAPI로 보호한다. |
| 비밀번호 저장 | 계정과 링크·공개 공유 비밀번호는 `Argon2id`(메모리 19 MiB·반복 2회·병렬도 1)로 저장한다. 기존 PBKDF2 비밀번호도 계속 검증하며 정답 확인 시 자동 전환한다. |
| 로그인·공유 보호 | 계정/공유 항목과 접속 IP의 비밀번호 실패를 각각 15분 동안 독립 집계한다. 어느 한쪽이 2회 실패하면 외부 서비스 없는 PoW 추가 확인(JavaScript·Web Worker·Web Crypto, 2분 유효·1회용)을 요구한다. 비밀번호 없는 공유는 제외하며, 기존 계정 5회/1분 잠금·공유 5회/15분 차단·HTTP 요청 제한을 별도로 유지한다. |
| 감사 기록 | 배포 이후 사건을 Windows DPAPI 보호 키 기반 `HMAC-SHA256` 체인으로 기록하며, 관리자의 `/Admin/Audit`에서 보존 체인을 검증한다(30일·논리적 100 MiB 보존). |

> 서버를 운영하는 관리자에게도 파일 내용을 숨기는 종단간 암호화 서비스는 아니다.

파일 키 구조(DEK·KEK), PoW 실패 집계와 동작 조건, DB 자동 갱신, 감사 기록 검증과 복구 절차는 [docs/security.md](docs/security.md)에 정리했다.

## Windows에서 실행

1. [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)을 설치한다.
2. 저장소를 내려받은 뒤 PowerShell에서 다음 명령을 실행한다.

   ```powershell
   dotnet run --no-launch-profile --project .\src\HANKAN.Web\HANKAN.Web.csproj
   ```

3. 서버 PC에서 기본 주소 `http://127.0.0.1:5180/`을 연다. `HANKAN_PORT`를 지정했다면 해당 포트를 사용한다. 콘솔에 표시된 일회용 설정 코드를 입력하고 관리자 이메일·비밀번호, 비어 있는 전용 저장 폴더의 **Windows 절대 경로**, 전체 용량 한도를 지정한다.
4. 최초 설정을 완료하면 앱을 중지하고 [접속 모드 설정](docs/access-mode.md)에 따라 HTTPS를 준비한 뒤 재시작한다. 기본 로컬 HTTP에서는 일반 로그인·가입·비밀번호 공유를 사용할 수 없다. HTTPS에서 일반 사용자는 계정을 만들고 VIEWER 또는 OWNER 권한을 신청하며 관리자는 로그인하여 승인한다. 승인된 사용자는 공용 폴더 탐색과 파일·ZIP 다운로드를 사용할 수 있고, 관리자·OWNER는 폴더 생성·업로드·이름 변경·이동·삭제를 수행할 수 있다.

새 실행은 기본적으로 루프백만 수신한다. 미설정·복구 상태에서도 루프백만 열며 같은 실행 중 설정을 마쳐도 외부 수신을 추가하지 않는다. 모드는 파일로 정하고 재시작 때 적용한다. 브라우저에서 복사한 공유 주소는 현재 접속한 origin을 사용한다.

계정·설정·SQLite 데이터베이스 `hankan.db`의 기본 데이터 폴더는 실행한 Windows 계정의 `%LOCALAPPDATA%\HANKAN`이며 `HANKAN_DATA_DIR`로 바꿀 수 있다. 업로드 파일은 최초 설정에서 지정한 폴더에 암호화되어 저장된다. 기존 데이터를 유지하려면 **같은 Windows 계정에서 실제 사용하는 앱 데이터 폴더와 파일 저장 폴더를 함께 보관**해야 한다. 둘 중 하나를 잃거나 다른 PC로 옮기면 파일에 접근하지 못할 수 있다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [docs/security.md](docs/security.md) | 파일 암호화·DPAPI 키 보호, 비밀번호 추가 확인(PoW)·실패 집계, DB 자동 갱신, 감사 기록 검증과 복구 |
| [docs/access-mode.md](docs/access-mode.md) | 접속 모드(`local`·`direct`·`tunnel`) 설정, 프록시·HTTPS 처리, 임시 인스턴스와 PFX·DPAPI 등록, HTTP·터널 설정 예 |
| [docs/autostart.md](docs/autostart.md) | `BILAB` 계정 로그온 시 예약 작업으로 설정 모드를 자동 시작·중지·복귀하는 절차 |
| [docs/verification.md](docs/verification.md) | Linux 빌드·정책 검사 방법, Windows 격리 시험 결과와 미완료 통합 검증 범위 |
| [CHANGELOG.md](CHANGELOG.md) | 버전별 눈에 보이는 변경 기록 |

---

이 저장소는 수업 시연용 버전이며, 후속 단계에서 상시 운영을 위한 배포·백업 운영·보안 점검 체계를 확장한다.
