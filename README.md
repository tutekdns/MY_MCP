# dfir-orchestrator

ARTEX 구조를 참고한 **DFIR 멀티에이전트 오케스트레이션** Claude Code 플러그인.
악성코드 분석 + 디지털 포렌식 + 위협 헌팅을 역할별 서브에이전트로 나누고, 독립된 **총괄 판정(Judge)** 이 모든 결과를
검증한 뒤, **보고서 에이전트**가 기존 보고서와 같은 형식의 한국어 PDF 를 만든다. FlareVM MCP 와 REA 를 도구로 쓴다.

```
사람 ⇄ Planner(메인 세션, dfir-orchestration 스킬)
          │ intent_id 만 전달 (결과 본문은 넘기지 않음)
          ▼
   ┌──────────┬────────────────┬─────────────────┬────────────┬───────────────┐
   │ triage   │ malware-static │ malware-dynamic │ forensics  │ threat-hunter │   작업 에이전트
   └────┬─────┴───────┬────────┴────────┬────────┴─────┬──────┴───────┬───────┘
        │ 쓰기/읽기    │                 │              │              │
        ▼             ▼                 ▼              ▼              ▼
   ┌──────────────────────── 공유 상태: dfir-orchestrator MCP (SQLite) ──────────────────────┐
   │ 엔티티 그래프(호스트·파일·프로세스·IOC) ⇄ 앵커 ⇄ 탐색 그래프(goal·intent·fact·finding·unknown) │
   │ 실행 trace(전문 검색) · 통합 타임라인 · 아티팩트(캡처·YARA·Sigma) · 환경 변경 기록              │
   └───────────────────────────────▲──────────────────────────────────▲──────────────────┘
                                   │ 판정만                            │ 번들 내보내기
                              dfir-judge                         dfir-reporter → PDF
```

## 에이전트 간 정보 공유

서브에이전트는 서로 직접 대화하지 않는다. 모두가 같은 공유 상태를 읽고 쓴다(ARTEX 와 같은 blackboard 방식).

| 경로 | 쓰는 쪽 | 읽는 쪽 | 예 |
|---|---|---|---|
| 그래프 (fact / finding / entity) | 작업 에이전트 | 모든 에이전트 | 정적: "RC4 키 위치 0x1000A3F0" → 동적이 그 주소에 Frida 훅 |
| 실행 trace 검색 | 작업 에이전트 (`log_trace`) | 작업 에이전트 (`search_worker_traces`) | 아직 정리 안 된 문자열·에러·오프셋 재활용 |
| unknown (질문) | 작업 에이전트 · Judge | Planner → 새 intent | "이 명령 ID 가 실제로 실행되나?" → malware-dynamic |
| todolist | Planner (한 번 기록) | Planner (매 라운드) | 의존 순서대로 한 단계씩 배정 |

ARTEX 는 그래프 변경 이벤트로 Planner 를 깨우지만, Claude Code 에는 그런 이벤트가 없으므로 서브에이전트가 반환될 때마다
Planner 가 `case_overview` 를 다시 읽는 라운드 루프로 대신한다.

## 판정(Judge) 규칙

* 작업 에이전트가 낸 finding 은 항상 `pending`. `judge_finding` / `prove_goal` 은 Judge 에이전트에게만 노출된다.
* 확정 조건: 직접 관찰, 또는 독립된 두 출처(정적+동적, 아티팩트+로그)의 일치. Judge 는 근거 1개 이상을 직접 재확인한다.
* `needs_evidence` 판정은 필요한 증거를 unknown 으로 만들어 Planner 가 다음 라운드에 배정한다.
* `prove_goal` 은 인용한 finding 이 모두 confirmed 일 때만 성공한다 (서버가 강제).
* 보고서에는 confirmed 결과만 결론으로 쓰이고, 나머지는 "한계 및 추가 분석 권고"와 부록 "판정 기록"으로 간다.

## 케이스 제약 (사용자의 하드 조건)

접수 때 사용자의 말을 `constraints` 로 저장하면 모든 작업자가 `claim_intent` 로 받고, 일부는 서버가 직접 강제한다.

| constraints | 의미 | 강제 |
|---|---|---|
| `static_only` | 정적 분석만 — 샘플 실행 금지 | 서버가 동적 intent 를 거부, 도중에 켜면 대기 중인 동적 intent 취소, 보고서에서 동적 장 제외 + 한계 명시 |
| `network: "fakenet_only"` (기본) | VM 네트워크 끊김, C2 는 FakeNet 으로만, 호스트 저장 금지 | 동적 에이전트 실행 전 확인 항목 |
| `snapshot_managed_by_user` | 사용자가 스냅샷 관리 | 작업자는 새로 찍지 않고 기록만 |
| `ransomware_decoy_only` (기본) | 랜섬웨어는 미끼 파일 폴더에서만 실행 | 동적 에이전트 지침 |
| `fresh_start` (기본) | 이전 세션 기억·결과 재사용 금지 | 공통 프로토콜 |
| `tool_paths`, `sample_paths` | 예: IDA `E:\IDA Professional 9.1` | 작업자에게 자동 전달 |

**재분석:** `supersede_intent_results(intent_id, reason)` 로 이전 동적 결과를 대체하면, 이전 결과는 기록으로만 남고
보고서에서 빠진다. 새 작업자는 이전 시도 요약(`previous_attempts`)을 받아 막혔던 지점부터 넘어서고,
보고서 동적 분석 장에는 "재분석" 표시와 사유가 들어간다.

## 정적·동적 분석 기준

* **정적:** REA 우선 + FlareVM 의 IDA. 주요 함수·로직마다 IDA Pseudocode 화면 캡처 필수. 암·복호화 루틴은 알고리즘 근거 ·
  키/IV 위치와 생성 방식 · 입력→처리→출력 흐름 · 호출 경로 · Python 재현과 결과까지가 완료 조건.
  Themida 등 프로텍터는 식별 → 정적으로 가능한 범위 → 언팩은 동적으로 넘김(정적만 케이스면 한계로 명시).
* **동적:** 안티VM·안티디버그·안티샌드박스 우회가 기본 절차(검사 방식 → 우회 → 전후 비교, 실패 지점은 주소·API 까지).
  범위는 C2 에서 최종 페이로드를 받기 직전까지. 드롭 파일 전부 수집·분석 의뢰, 복호화 루틴 런타임 실측.
  필수 산출물: 프로세스 실행 그래프 · 실행 순서 타임라인 · 단계별 동작 요약.


**동적 분석의 디버거 경로** — IDA 로 브레이크포인트 지점을 먼저 잡고, IDA 가 실패하면(미설치·플러그인 무응답·오류, 재시도 1회 후)
그 사실을 기록한 뒤 **x64dbg 로 전환**해 같은 지점에서 레지스터·버퍼를 실측한다. 보고서 그림은 x64dbg CPU 창 캡처로 대신한다.
x64dbg 도 안 되면 Frida 훅으로 확인한다.
## 구성

```
dfir-orchestrator/
├─ .claude-plugin/plugin.json
├─ .mcp.json                         # dfir-orchestrator MCP 서버 등록
├─ server/orchestrator_mcp.py        # 공유 상태 서버 (32개 도구, mcp SDK 1.x/2.x 호환)
├─ agents/                           # 서브에이전트 7종 (scripts/gen_agents.py 로 생성)
│   dfir-triage · dfir-malware-static · dfir-malware-dynamic · dfir-forensics
│   dfir-threat-hunter · dfir-judge · dfir-reporter
├─ skills/
│   ├─ dfir-orchestration/SKILL.md   # Planner 플레이북 (메인 세션)
│   ├─ dfir-install/SKILL.md         # 대화형 설치 — 값을 물어보고 install.ps1 실행 안내
│   └─ dfir-report/
│       ├─ SKILL.md                  # 보고서 절차
│       ├─ scripts/bundle_to_spec.py # 케이스 번들 → 보고서 초안 spec (데이터 자동 채움 + [TODO])
│       ├─ scripts/build_report.py   # spec → PDF (ReportLab, 참고 보고서 양식)
│       ├─ references/report_spec.md # spec 형식 · 장 구성 · 문체 규칙
│       ├─ examples/sample_report.json
│       └─ fonts/                    # 나눔고딕·나눔고딕코딩 (OFL) — Windows 에선 맑은 고딕 자동 사용
├─ settings/settings.example.json    # 실행 계열 도구 'ask' 승인 게이트
├─ install.ps1                       # 원샷 설치 — 호스트 + VM (FLARE-VM → REA → 포렌식·IDA·x64dbg MCP → 허브)
├─ vm/                               # VM 안에서 실행되는 설치 단계 (WinRM 부트스트랩, FLARE-VM, 도구·MCP, 네트워크 확정)
├─ vm-mcp/win-forensics-mcp/         # VM 안에서 도는 Windows 포렌식 MCP (EZ Tools·Hayabusa·Chainsaw·Volatility 3)
└─ scripts/gen_agents.py             # 서버 이름에 맞춰 에이전트 tools 목록 재생성
```

## 설치

깨끗한 호스트와 깨끗한 Windows VM 에서 시작한다고 가정한다. **사용자가 미리 해 둘 준비**를 마친 뒤,
**설치 명령 하나**(또는 Claude 에게 요청)로 아래가 모두 끝난다.

* **호스트** — [FLARE-VM MCP](https://github.com/zixuantemp/flarevm-mcp)(Windows 호스트에 직접 설치, WSL 불필요), 오케스트레이터 플러그인, Claude Desktop(·Claude Code) MCP 등록
* **VM** — FLARE-VM → REA → 포렌식 도구 + 포렌식 MCP → IDA Pro MCP → x64dbg MCP → MCP 허브,
  끝나면 Host-only 로 격리하고 스냅샷

### 설치 전 준비 (사용자가 직접)

| # | 준비 항목 | 필수 | 설명 |
|---|---|---|---|
| 1 | 호스트에 **VMware Workstation** 설치 | 필수 | `vmrun` 이 함께 설치된다 (VM 제어·스냅샷에 사용) |
| 2 | **Windows 10/11 VM** 생성 + **VMware Tools** 설치 | 필수 | 디스크 60GB 이상, 메모리 4GB 이상 권장. VM 계정 이름에 공백·특수문자 없이 |
| 3 | VM 에서 **Windows Defender 끄기** — 실시간 보호 **+ 변조 보호(Tamper Protection)** | 필수 | FLARE-VM 요구사항. 변조 보호는 Microsoft 가 스크립트로 끌 수 없게 막아 두어 직접 꺼야 한다. 설정 › 개인 정보 및 보안 › Windows 보안 › 바이러스 및 위협 방지 › 설정 관리 (가능하면 그룹 정책으로도 끄기) |
| 4 | VM 에서 **Windows Update 끄기** | 권장 | FLARE-VM 설치가 끝날 때까지 |
| 5 | VM 에 **IDA Pro 설치** | 선택 | 설치되어 있으면 IDA Pro MCP 를 설치하고 REA 의 분석 엔진으로 쓴다. **미설치면 IDA Pro MCP 설치를 건너뛴다** (REA 의 네이티브 바이너리 분석은 제한됨) |
| 6 | VMware 에 **Host-only 네트워크(VMnet1)** 존재 확인 | 필수 | 가상 네트워크 편집기. VM 네트워크 종류는 바꿀 필요 없다 — 설치 중엔 스크립트가 NAT 로 바꾸고 끝나면 Host-only 로 전환 |
| 7 | 호스트 **관리자 PowerShell** | 필수 | Python · Git · Node.js 가 없으면 winget 으로 자동 설치 |

### 설치 방법 1 — Claude 에게 요청 (값을 물어보며 진행)

Claude 에게 아래처럼 요청하면, 준비 항목을 하나씩 확인하고 필요한 값(VMX 경로, VM 계정, IDA Pro 경로 등)을 물어본 뒤
완성된 명령을 보여주고 실행까지 안내한다. VM 비밀번호는 채팅으로 묻지 않고 스크립트 창에서만 입력한다.

```text
https://github.com/tutekdns/MY_MCP 의 skills/dfir-install/SKILL.md 절차대로 DFIR 분석 환경을 설치해줘.
필요한 값은 나한테 물어봐.
```

플러그인이 이미 설치되어 있으면 `/dfir-install` 로 같은 절차를 시작할 수 있다.

### 설치 방법 2 — PowerShell 직접 실행

```powershell
git clone https://github.com/tutekdns/MY_MCP.git
cd MY_MCP
powershell -ExecutionPolicy Bypass -File .\install.ps1 -VmxPath '<VMX Path>' -GuestUser '<VM 계정>'
```

| 자리표시 / 옵션 | 넣을 값 |
|---|---|
| `<VMX Path>` | 분석 VM 의 `.vmx` 파일 전체 경로 (작은따옴표로 감싸기 — `$` 가 들어간 경로도 안전) |
| `<VM 계정>` | VM 의 로컬 관리자 계정 이름 (비밀번호는 실행 중 창에서 입력, 저장 안 함) |
| `-IdaDir '<IDA 경로>'` | VM 안 IDA 설치 폴더. 생략하면 자동 탐색, 없으면 IDA Pro MCP 건너뜀 |
| `-FlareVmMcpRepo '<git 주소>'` | FLARE-VM MCP 저장소 (기본 `https://github.com/zixuantemp/flarevm-mcp`) |
| `-SkipFlareVmMcp` | FLARE-VM MCP 설치 생략 |
| `-Name '<이름>'` | 이미 FLARE-VM MCP 가 있는 호스트에 **따로 설치** (예: `test` → `flarevm-mcp-test`, `vm-test-rea`, 비밀번호 항목 `flarevm-test`). 기존 등록·설정·비밀번호는 건드리지 않는다. 생략했는데 다른 `flarevm-mcp` 등록이 있으면 설치 시작 전에 멈춘다 |
| `-FlareTimeoutHours <시간>` | FLARE-VM 설치를 기다리는 최대 시간 (기본 8). 넘으면 스크립트만 멈추고 VM 안 설치는 계속된다 — 같은 명령을 다시 실행하면 이어서 기다린다 |
| `-EvidenceRoots '<경로>'` | 포렌식 MCP 가 읽을 VM 안 증거 폴더 (기본 `E:\evidence`) |
| `-SkipSymbols` | Volatility 심볼 팩(약 1GB) 생략 — 메모리 분석을 안 할 때 |
| `-SkipX64dbg` | x64dbg MCP 생략 |
| `-SkipHost` | VM 쪽만 설치 |
| `-NoSnapshot` | 설치 전·후 스냅샷 생략 |

### 설치 과정 (자동)

| 단계 | 내용 |
|---|---|
| 1 | 사전 확인 — 관리자 권한, vmrun, VMware Tools 동작, 호스트 Python·Git·Node.js |
| 2 | 스냅샷 `dfir-before-install`, VM 네트워크를 NAT 로 (설치 중 인터넷 필요) |
| 3 | VMware Tools 로 VM 안에서 **WinRM 활성화** — 필요하면 VM 화면에 관리자 승인(UAC) 창 1회 |
| 4 | 설치 스크립트를 VM 으로 복사 (이후 모든 작업은 WinRM 관리자 세션) |
| 5 | **FLARE-VM 무인 설치** — 공식 설치 스크립트, 재부팅 자동 이어서, 보통 수 시간. 이미 설치돼 있으면 건너뜀 |
| 6 | **Node 22**(REA 전용, FLARE-VM 의 Node 23 과 별도) → **REA** → **포렌식 도구 + 포렌식 MCP** → **IDA Pro MCP**(IDA 있을 때, FLARE-VM MCP 의 IDA 도구용 플러그인 포함) → FLARE-VM MCP 파일 전송용 **SMB 공유**(`KaliShare` → `C:\Share`) → **x64dbg MCP** → **MCP 허브**(포트 8090 하나) |
| 7 | VM 네트워크를 **Host-only 로 전환**, 방화벽(WinRM 5985 · SMB 445 · 허브 8090)을 호스트 IP 만 허용, FakeNet 예외, 허브 시작 |
| 8 | 스냅샷 `dfir-ready` 와 `clean` (FLARE-VM MCP 가 샘플 실행 사이에 되돌리는 지점) |
| 9 | 호스트: **FLARE-VM MCP 를 Windows 에 직접 설치**(전용 Python 가상환경, VM IP·계정·스냅샷 설정까지 `.env` 자동 작성, VM 비밀번호는 Windows 자격 증명 관리자에 저장), Claude Desktop 설정에 MCP 등록(기존 설정 백업), 오케스트레이터 플러그인, 에이전트 도구 목록 재생성 |
| 10 | MCP 허브 응답 확인 |

FLARE-VM MCP 는 VM 에 FLARE-VM 이 설치된 것을 확인한 뒤에만 호스트에 설치된다(5단계 → 9단계). FLARE-VM 이 없으면 건너뛰고 경고한다.

다시 실행해도 안전하다 — 끝난 단계(FLARE-VM, Node 22, 도구)는 감지해서 건너뛴다.
VM 쪽 결과는 VM 안 `C:\dfir\install_summary.json`, 로그는 `C:\dfir\*.log` 에 남는다.

**등록되는 MCP** (Claude Desktop 재시작 후): `flarevm-mcp`, `dfir-orchestrator`, `vm-rea`, `vm-win-forensics`,
`vm-ida`(IDA 있을 때), `vm-x64dbg`. VM 의 MCP 들은 허브 하나(`http://<VM IP>:8090/servers/<이름>/sse`)를 통해 연결된다.

**FLARE-VM MCP** — `%USERPROFILE%\flarevm-mcp` 에 설치되고(가상환경 `%USERPROFILE%\.flarevm-mcp\venv`), 설정은
`%USERPROFILE%\flarevm-mcp\.env`(비밀번호 없음). VM 비밀번호는 **Windows 자격 증명 관리자**(일반 자격 증명 `flarevm`)에 저장된다.
FLARE-VM MCP 는 원래 리눅스의 `smbclient` 로 8KB 넘는 파일을 옮기는데, 이 저장소의 `host\flarevm_win` 이 같은 명령(put/get)을
Windows SMB 로 처리하는 `smbclient.exe` 를 가상환경에 넣어 준다. 스냅샷은 VMware `vmrun.exe` 를 직접 사용한다.

* 호스트 → VM 업로드: **바탕화면** 또는 **다운로드** 폴더에 있는 파일만 (그 밖의 경로는 FLARE-VM MCP 가 거부)
* VM → 호스트 다운로드: `바탕화면\analysis`

### 알아 둘 점

* 실제 깨끗한 VM 에서 처음부터 끝까지 돌려 본 검증은 아직 없다. 스크립트 문법 검사, 핵심 로직(VMX 수정, 설정 병합,
  FakeNet 예외) 단위 테스트, 포렌식 MCP 기능 테스트까지 했다. 첫 설치에서 문제가 나면 출력과 위 로그를 보고 고친다.
* REA 는 Node 22.19 이상이 필요하고(23·25 미지원), Windows 에서는 일부 기능(Hopper, Linux 전용 분석기)이 동작하지 않는다.
  설치 후 `C:\dfir\rea_doctor.json` 으로 사용 가능 기능을 확인한다.
* MCP 허브는 VM 분석 계정이 로그인해 있을 때 실행된다(x64dbg 화면이 필요해서). 설치 중 자동 로그인을 설정한다.
* FLARE-VM MCP 의 IDA 도구는 IDA 가 GUI 로 떠 있을 때 동작한다(`ida_launch_and_wait` 로 띄움). IDA 9 는 실행 파일이
  `ida.exe` 이므로 케이스 제약 `tool_paths.ida` 에 경로를 넣어 두면 에이전트가 그 경로로 띄운다.
* 수동 설치·기존 VM 에 붙이는 방법은 `vm-mcp/win-forensics-mcp/README.md` 와 아래 "플러그인만 설치" 참고.

### 오케스트레이터만 설치 (FLARE-VM MCP · REA 가 이미 있을 때)

VM 에는 아무것도 설치하지 않고, 기존 MCP 등록도 바꾸지 않는다. 호스트의 PowerShell(관리자 아니어도 됨)에서:

```powershell
git clone https://github.com/tutekdns/MY_MCP.git; cd MY_MCP        # 이미 받았으면 git pull
powershell -ExecutionPolicy Bypass -File .\install_orchestrator.ps1
```

| 옵션 | 넣을 값 |
|---|---|
| `-FlareVmName '<이름>'` | 기존 FLARE-VM MCP 등록 이름 (기본 `flarevm-mcp`) |
| `-ReaName '<이름>'` | 기존 REA MCP 등록 이름 (기본 `rea`) |
| `-ForensicsName '<이름>'` | 포렌식 MCP 가 있으면 그 이름 (없으면 생략) |
| `-X64dbgName '<이름>'` | 별도 x64dbg MCP 가 있으면 그 이름. 없어도 동적 분석은 FLARE-VM MCP 의 x64dbg 도구를 쓴다 |

하는 일: 플러그인을 `%USERPROFILE%\.dfir-orchestrator\plugin` 에 복사하고 Python 패키지 설치 → 에이전트 도구 목록을 위 이름으로 생성 →
Claude Desktop 설정에 `dfir-orchestrator` 추가(백업 남김) → `claude` CLI 가 있으면 Claude Code 에도 등록하고 에이전트 7개와 스킬을
`~/.claude` 에 복사, Claude Code 에 FLARE-VM MCP·REA 가 없으면 Claude Desktop 설정에서 가져온다. 케이스 DB 는
`%USERPROFILE%\.dfir-orchestrator\orchestrator.db`. 끝나면 Claude Desktop 을 트레이에서 완전히 종료했다가 다시 실행한다.

`settings/settings.example.json` 을 `.claude/settings.json` 에 병합하면 샘플 실행·PowerShell·Frida·디버거 같은 도구는
서브에이전트가 호출해도 사람에게 승인을 묻는다.

## 사용

```
/dfir-orchestration
E:\samples\movie32.dll 분석하고, 감염 PC WS-07 의 EVTX(E:\evidence\ws07) 도 같이 봐줘.
보고서랑 초보자 가이드 둘 다 PDF 로.
```
Planner 가 케이스·목표·todolist 를 만들고 라운드마다 서브에이전트를 보낸다. 샘플 실행 같은 단계는 승인 요청이 온다.

보고서만 따로 만들 때:
```bash
python skills/dfir-report/scripts/bundle_to_spec.py bundle.json -o report.json        # 초안
# report.json 의 [TODO] 채우기
python skills/dfir-report/scripts/build_report.py report.json -o 분석보고서.pdf
```

## 보고서 양식

참고 보고서(Mustang Panda PlugX LNK · COPPERHEDGE · Gunra · GuLoader)의 양식을 재현한다.
* **정밀 분석 보고서**: 갈색 표지 + 주황 띠, 요약표, "보고서 구성", 목차(점선), `TLP:AMBER · 내부 배포용` 머리말,
  `MD5 …` 꼬리말, 장/절(가·나·다)/`[표 N]`/`[그림 N]` 자동 번호, 12장 + 부록.
* **초보자 실습 가이드**: 초록 표지 + 노란 띠, `[주의]` `[알아두기]` `[확인 포인트]` 콜아웃, `1)` 단계, 0장부터.
* 개선점: 긴 코드 줄 자동 줄바꿈(↳)과 페이지 넘김 (참고 보고서는 YARA·스크립트가 오른쪽으로 잘림),
  세로로 긴 IDA 캡처 자동 분할 `(1/3)`, 목차의 `ATT&CK;` 표기 오류 수정, `[TODO]` 가 남으면 렌더링 거부.
* 사례별 장 구성(malware / incident / hunt)과 문체 규칙은 `skills/dfir-report/references/report_spec.md`.

이 도구는 승인된 격리 환경에서의 방어·탐지·대응 목적으로 만든 것이다.
