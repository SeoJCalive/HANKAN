<div align="center">
  <img src="src/HANKAN.Web/wwwroot/icons/hankan-symbol.svg" alt="한칸 심벌" width="64" height="64">
  <h1>한칸 (HAN:KAN)</h1>
  <p><strong>Windows PC에서 직접 운영하는 권한 승인형 웹 공용 파일 저장소</strong></p>
  <p>
    관리자가 지정한 저장 폴더와 용량 안에서 승인된 사용자가 브라우저로 파일을 관리하고,<br>
    링크 공유와 공개 목록으로 필요한 파일만 전달합니다.
  </p>
  <p>
    <code>Windows</code> · <code>.NET 10</code> · <code>ASP.NET Core</code> · <code>SQLite</code>
  </p>
  <p>
    <a href="#역할과-권한">역할과 권한</a> ·
    <a href="#주요-기능">주요 기능</a> ·
    <a href="#화면-둘러보기">화면 둘러보기</a> ·
    <a href="#시작하기">시작하기</a> ·
    <a href="#기본-보안">기본 보안</a> ·
    <a href="#문서">문서</a>
  </p>
</div>

<br>

<p align="center">
  <img src="docs/images/files.png" alt="한칸 공용 저장소 화면" width="840">
</p>
<p align="center">
  <sub>공용 저장소 — 폴더 트리 탐색, 폴더·업로드 작업, 저장소 사용량 확인을 한 화면에서 처리합니다.</sub>
</p>

## 역할과 권한

설정이 끝난 저장소는 비로그인 방문자에게 **공개 파일 목록**을 기본 화면으로 보여 줍니다. 공용 저장소에 들어가려면 계정을 만든 뒤 관리자의 권한 승인을 받아야 합니다.

| 역할 | 진입 조건 | 할 수 있는 일 |
| --- | --- | --- |
| **방문자** | 비로그인 | 공개 파일 목록 열람·다운로드, 전달받은 공유 링크 다운로드, 계정 가입 및 권한 신청 |
| **VIEWER** | 가입 후 관리자 승인 | 공용 저장소 폴더 탐색, 파일 및 다중 선택 ZIP 다운로드, 저장소 사용량 확인 |
| **OWNER** | 가입 후 관리자 승인 | VIEWER 권한 전체 + 폴더 생성·이름 변경·삭제, 파일 업로드, 일괄 이동·삭제, 링크 전용 공유 생성·관리 |
| **관리자** | 최초 설정에서 생성 | OWNER 권한 전체 + 저장 폴더·용량 설정, 계정 권한 승인, 공개 목록 게시, 구성 정보·감사 기록 확인 |

## 주요 기능

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>저장소 설정과 용량 관리</strong><br><br>
      최초 설정에서 일회용 코드로 관리자 계정, 비어 있는 전용 저장 폴더, 전체 용량 한도를 정합니다. 공용 파일 화면에서 현재 사용 용량과 전체 용량을 함께 확인합니다.
    </td>
    <td width="50%" valign="top">
      <strong>폴더 탐색과 일괄 작업</strong><br><br>
      공용 저장소를 폴더 트리로 탐색하고 원하는 폴더에 파일을 올립니다. 업로드 중 취소가 가능하며, 여러 파일·폴더를 골라 하위 항목까지 ZIP 하나로 내려받거나 끌어 놓기·목적지 창으로 이동·삭제합니다.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>링크 공유와 공개 목록</strong><br><br>
      파일 대화창에서 주소를 아는 사람에게만 전달하는 <strong>링크 전용 공유</strong>를 만들거나, 관리자가 비로그인 첫 화면인 <strong>공개 목록</strong>에 게시합니다. 만료 시각(기본 1일·최대 7일), 공유 취소, 선택 비밀번호를 지원합니다.
    </td>
    <td width="50%" valign="top">
      <strong>접속 모드와 감사 기록</strong><br><br>
      로컬(<code>local</code>), 직접 HTTPS(<code>direct</code>), 터널(<code>tunnel</code>) 모드로 운영 환경에 맞춰 접속 경로를 구성합니다. 관리자는 감사 기록 화면에서 주요 사건 이력과 보존 체인 검증 결과를 확인합니다.
    </td>
  </tr>
</table>

## 화면 둘러보기

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/share-dialog.png" alt="공유 만들기 대화상자">
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/audit.png" alt="관리자 감사 기록 화면">
    </td>
  </tr>
  <tr>
    <td valign="top">
      <strong>공유 만들기</strong><br>
      <sub>링크 전용·공개 목록 중 공유 방식을 고르고 만료 시각과 선택 비밀번호를 지정합니다.</sub>
    </td>
    <td valign="top">
      <strong>감사 기록</strong><br>
      <sub>보존 체인 검증 상태(<code>OK</code>)와 최근 사건 이력을 한 화면에서 확인합니다.</sub>
    </td>
  </tr>
</table>

## 시작하기

Windows 환경과 [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)가 필요합니다.

1. 저장소를 내려받은 뒤 PowerShell에서 앱을 실행합니다.

   ```powershell
   dotnet run --no-launch-profile --project .\src\HANKAN.Web\HANKAN.Web.csproj
   ```

2. 서버 PC에서 `http://127.0.0.1:5180/`에 접속합니다(`HANKAN_PORT`를 지정했다면 해당 포트를 사용합니다). 콘솔에 표시된 일회용 설정 코드를 입력하고 관리자 이메일·비밀번호, 비어 있는 전용 저장 폴더의 **Windows 절대 경로**, 전체 용량 한도를 지정합니다.
3. 최초 설정을 마치면 앱을 중지하고 [접속 모드 설정](docs/access-mode.md)에 따라 HTTPS를 준비한 뒤 재시작합니다. 기본 로컬 HTTP에서는 일반 로그인·가입·비밀번호 공유를 사용할 수 없습니다.
4. HTTPS로 접속하면 사용자는 계정을 만들어 `VIEWER` 또는 `OWNER` 권한을 신청하고, 관리자는 로그인해 권한을 승인합니다.

### 접속 모드

접속 모드는 앱 데이터 폴더의 `access-mode.json`에서 정하며 재시작 시 적용됩니다.

| 모드 | 설명 |
| --- | --- |
| `local` | 기본값. `127.0.0.1` 루프백 HTTP만 수신하며 최초 설정·복구·로컬 확인에 사용합니다. |
| `direct` | 지정한 IP·포트에 직접 바인딩합니다. PFX 인증서 기반 HTTPS 또는 명시 허용 HTTP를 지원합니다. |
| `tunnel` | 앱은 루프백만 수신하고 Quick 또는 고정 터널(`cloudflared`) 커넥터와 연동합니다. |

> [!IMPORTANT]
> 계정·설정·SQLite 데이터베이스(`hankan.db`)는 기본적으로 실행한 Windows 계정의 `%LOCALAPPDATA%\HANKAN`에 저장되며 `HANKAN_DATA_DIR`로 변경할 수 있습니다. 업로드 파일은 최초 설정에서 지정한 저장 폴더에 암호화되어 저장됩니다.
> 기존 데이터를 유지하려면 **같은 Windows 계정에서 앱 데이터 폴더와 파일 저장 폴더를 함께 보관**해야 합니다. 둘 중 하나를 잃거나 다른 PC로 옮기면 파일에 접근하지 못할 수 있습니다.

## 기본 보안

한칸은 저장소 운영에 필요한 보호 경계를 서비스 안에 기본으로 두고 있습니다.

- **저장 암호화와 키 보호**: 업로드 파일은 `AES-256-GCM`으로 암호화해 저장하고, 파일 키를 감싸는 키는 Windows CurrentUser DPAPI로 보호합니다.
- **비밀번호 저장과 입력 방어**: 계정과 공유 비밀번호는 `Argon2id`로 저장하며, 비밀번호 오입력 시 외부 서비스 없는 PoW 추가 확인과 계정 잠금·공유 차단·HTTP 요청 제한을 함께 적용합니다.
- **전송·공유 경계**: 일반 로그인·가입·비밀번호 공유는 HTTPS에서 사용하고 평문 HTTP에서는 비밀번호 기능과 공유 생성을 막습니다. 공유 파일은 만료·취소와 변조 여부를 검사합니다.
- **감사 기록 무결성**: 배포 이후 사건은 DPAPI 보호 키 기반 `HMAC-SHA256` 체인으로 기록하며, 감사 기록 화면에서 보존 체인을 검증할 수 있습니다.

> [!NOTE]
> 서버를 운영하는 관리자에게도 파일 내용을 숨기는 종단간 암호화 서비스는 아닙니다. 키 보호 구조, PoW 실패 집계와 동작 조건, DB 자동 갱신, 감사 기록 검증·복구 절차는 [보안 설계](docs/security.md)에서 확인할 수 있습니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [docs/security.md](docs/security.md) | 파일 암호화·DPAPI 키 보호, 비밀번호 추가 확인(PoW)·실패 집계, DB 자동 갱신, 감사 기록 검증과 복구 |
| [docs/access-mode.md](docs/access-mode.md) | 접속 모드(`local`·`direct`·`tunnel`) 스키마, 프록시·HTTPS 처리, 임시 인스턴스와 PFX·DPAPI 등록, 설정 예 |
| [docs/autostart.md](docs/autostart.md) | `BILAB` 계정 로그온 시 예약 작업으로 설정 모드를 자동 시작·중지·복귀하는 절차 |
| [docs/verification.md](docs/verification.md) | Linux 빌드·정책 검사 방법, Windows 격리 시험 결과와 미완료 통합 검증 범위 |
| [CHANGELOG.md](CHANGELOG.md) | 버전별 변경 기록 |
