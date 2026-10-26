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
│   └─ dfir-report/
│       ├─ SKILL.md                  # 보고서 절차
│       ├─ scripts/bundle_to_spec.py # 케이스 번들 → 보고서 초안 spec (데이터 자동 채움 + [TODO])
│       ├─ scripts/build_report.py   # spec → PDF (ReportLab, 참고 보고서 양식)
│       ├─ references/report_spec.md # spec 형식 · 장 구성 · 문체 규칙
│       ├─ examples/sample_report.json
│       └─ fonts/                    # 나눔고딕·나눔고딕코딩 (OFL) — Windows 에선 맑은 고딕 자동 사용
├─ settings/settings.example.json    # 실행 계열 도구 'ask' 승인 게이트
├─ setup.ps1                         # 원샷 설치 (호스트 + VM)
├─ vm-mcp/win-forensics-mcp/         # VM 안에서 도는 Windows 포렌식 MCP (EZ Tools·Hayabusa·Chainsaw·Volatility 3)
└─ scripts/gen_agents.py             # 서버 이름에 맞춰 에이전트 tools 목록 재생성
```

## 설치

**원샷 설치 (권장)** — 호스트에서 한 번 실행하면 호스트와 지정한 VM 설정이 모두 끝난다.
VMware 네트워크(VM 에 Host-only 어댑터)만 미리 설정해 두면 된다. 호스트 TrustedHosts 에 VM IP 를 넣어야 하는 첫 실행은 **관리자 PowerShell** 에서 실행한다.

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1 `
  -VmxPath '<VMX Path>' `
  -VmIP <VM IP> -GuestUser <VM 계정> -Snapshot -ApplyPermissions
```

| 단계 | 내용 |
|---|---|
| 1 | 사전 확인: Claude Code, Python, 호스트 전용망 주소, VM 계정(비밀번호는 저장 안 함), **WinRM 연결 · 호스트 TrustedHosts 에 VM IP 추가 · 원격 세션 관리자 권한 확인** |
| 2 | `-Snapshot` 시 변경 전 VM 스냅샷 (vmrun 은 이 용도로만 사용) |
| 3 | 오프라인 번들 다운로드 (`vm-mcp/win-forensics-mcp/fetch_on_host.ps1`) |
| 4 | VM 으로 복사 — **WinRM 만 사용** (연결 불가 시 원인과 함께 중단, 다른 방법으로 우회하지 않음) |
| 5 | VM 안에서 WinRM 관리자 세션으로 설치 — 포렌식 도구·방화벽(호스트 IP만)·FakeNet 예외(445·5985·8091)·자동 시작 |
| 6 | 호스트: 플러그인을 `~/.claude/skills/dfir-orchestrator` 에 설치, Python 의존성, `win-forensics` MCP 등록, 에이전트 재생성, (`-ApplyPermissions`) 권한 병합 |
| 7 | VM 엔드포인트 응답 확인, `claude mcp list` |

| 자리표시 | 넣을 값 |
|---|---|
| `<VMX Path>` | 분석 VM 의 `.vmx` 파일 전체 경로 (작은따옴표로 감싸기 — `$` 가 들어간 경로도 안전) |
| `<VM IP>` | VM 의 Host-only 어댑터 IP (VM 에서 `ipconfig`) |
| `<VM 계정>` | VM 의 로컬 관리자 계정 이름 (비밀번호는 실행 중에 입력) |

호스트 IP(VMnet1)는 `<VM IP>` 와 같은 대역에서 자동으로 찾는다. 다르면 `-HostIP <호스트 IP>` 로 지정한다.

자세한 포렌식 MCP 설명은 `vm-mcp/win-forensics-mcp/README.md`.

### 수동 설치

전제: Claude Code 에 FlareVM MCP 와 REA 가 이미 등록되어 있어야 한다 (`claude mcp list`).
Python 3.10+ 와 `pip install -r server/requirements.txt`.

**A. 플러그인으로 (권장)**
```bash
# 한 세션만 시험
claude --plugin-dir /path/to/dfir-orchestrator
# 계속 쓰기: ~/.claude/skills/ 아래에 두면 다음 세션부터 dfir-orchestrator@skills-dir 로 로드됨
claude plugin validate /path/to/dfir-orchestrator
```

**B. 수동 등록**
```bash
claude mcp add dfir-orchestrator -- python /path/to/dfir-orchestrator/server/orchestrator_mcp.py
python scripts/gen_agents.py --manual          # 오케스트레이터 도구 이름을 수동 등록용으로
cp agents/*.md ~/.claude/agents/
cp -r skills/dfir-orchestration skills/dfir-report ~/.claude/skills/
```

**공통**
* FlareVM / REA 서버 이름이 `flarevm-mcp` / `rea` 가 아니면: `python scripts/gen_agents.py --flarevm <이름> --rea <이름>`.
* `settings/settings.example.json` 을 `.claude/settings.json` 에 병합 — 샘플 실행·PowerShell·Frida·디버거는
  서브에이전트가 호출해도 사람에게 승인을 묻는다.
* 케이스 DB 위치: 기본 `./.dfir/orchestrator.db` (작업 폴더 기준). 바꾸려면 `DFIR_ORCH_DB` 환경 변수.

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
