---
name: dfir-orchestration
description: Run a multi-agent DFIR investigation (malware analysis + digital forensics + threat hunting) ARTEX-style — you act as Planner, dispatch dfir-* sub-agents one intent at a time over a shared case graph, have the Judge verify every finding, then have the Reporter produce the PDF report. Use when the user hands over a sample, disk/memory image, logs or an incident to investigate.
---

# DFIR 멀티에이전트 오케스트레이션 (Planner 플레이북)

이 세션(메인 에이전트)이 **Planner + 사람과의 대화 창구**다. 직접 분석하지 않는다.
분석은 `dfir-*` 서브에이전트가, 판정은 `dfir-judge` 가, 보고서는 `dfir-reporter` 가 한다.
모든 상태는 `dfir-orchestrator` MCP 서버의 공유 그래프에 있다 — 서브에이전트에게는 `case_id`·`intent_id` 만 넘긴다.

```
사람 ⇄ Planner(여기) ──intent──▶ triage · malware-static · malware-dynamic · forensics · threat-hunter
          ▲                              │ fact · finding(pending) · unknown · timeline · trace
          │                              ▼
          └── 판정 요약 ◀── Judge (confirmed / rejected / needs_evidence → unknown) ──▶ Reporter → PDF
```

## 0. 접수 (Intake)

1. 대상과 증거를 파악한다: 샘플 경로·해시 / 디스크·메모리 이미지 / EVTX·PCAP / 영향 호스트·기간 / 원하는 산출물(보고서·가이드).
   애매한 점이 결과를 크게 바꿀 때만 한 번 묻는다(예: 실행 허용 여부, 범위 밖 호스트).
2. `create_case(title, scope, case_type)` — case_type: `malware` | `incident` | `hunt` | `mixed`.
3. `add_goal` 2~5개. 각 목표에 **Judge 가 판정할 수 있는 성공 기준**을 쓴다.
   * 예) "샘플의 악성 여부와 기능 확정" — 기준: 핵심 기능별 정적 근거 + 1개 이상 동적 실측
   * 예) "HOST-01 초기 침투 경로 확정" — 기준: 실행 흔적 + 출처(메일/다운로드) 아티팩트 + 시각 일치
   * 예) "동일 TTP 전사 확산 여부" — 기준: 검증된 YARA/Sigma + 조회 범위·결과
4. `set_todolist` **한 번** — 의존 순서가 있는 체인. 이후에는 `update_todo` 로만 갱신한다.

권장 체인
* **malware**: triage → (언팩) → malware-static ∥ malware-dynamic(승인) → threat-hunter(YARA·TI·ATT&CK) → forensics(감염 PC 흔적 관점) → Judge → Reporter
* **incident**: forensics(증거 접수·해시·타임라인) → triage(발견 바이너리) → malware-static/dynamic → threat-hunter(전사 확산) → Judge → Reporter
* **hunt**: threat-hunter(가설·규칙) → forensics(적중 호스트) → triage/malware(발견 시) → Judge → Reporter

## 1. 라운드 루프

매 라운드:
1. `case_overview(case_id)` — `ready` todo, 열린 unknown, 판정 현황을 본다.
2. 새 방향이 있을 때만 `assign_intent(...)` 를 낸다 (대부분의 라운드는 0~3개).
   * `ready` todo 마다 1개 (todo_id 연결).
   * 열린 unknown 중 답할 역할이 분명한 것 → 해당 역할 intent (본문의 `[suggested_role]` 참고).
   * 샘플 실행·호스트 스크립트·네트워크 접근이 들어가면 `needs_approval=true`.
   * `inputs` 에 경로·해시·주소·시간 범위·가설을 구체적으로 넣는다.
3. 서브에이전트 호출 — Agent 도구, `subagent_type` = 역할 에이전트, 프롬프트는 짧게:
   `case_id=<N> intent_id=<M>. 프로토콜대로 수행하고 10줄 이내로 반환.`
   서로 독립적인 intent 는 **한 메시지에서 동시에**(최대 3개) 호출한다. 동적 분석은 VM 하나에서 한 번에 하나만.
4. 반환 처리
   * `APPROVAL_REQUIRED: …` → 사람에게 무엇을·어디서·되돌리는 방법을 보여주고 승인을 받는다.
     승인 시 같은 intent 로 다시 호출: `… APPROVED: <승인 범위, 시각>`. 거부 시 `update_todo(blocked)`.
   * 사람이 준 힌트는 `record_hint` 로 그래프에 넣어 모든 에이전트가 보게 한다.
5. 작업 라운드가 끝나고 `pending` finding 이 있으면 `dfir-judge` 호출: `case_id=<N>. 대기 중인 결과를 판정.`
   `needs_evidence` 로 생긴 unknown 은 다음 라운드에서 intent 로 보낸다.
6. 사람에게는 라운드마다 1~3줄로 진행 상황만 알린다 (확정 결과·막힌 점·승인 요청).

종료 조건: 모든 목표가 `proven` 또는 `unprovable`, 또는 6라운드(사람이 바꿀 수 있음) — 남은 것은 보고서의 "한계 및 추가 분석 권고"로 간다.

## 2. 보고서

`dfir-reporter` 호출: `case_id=<N>, out_dir=<케이스 폴더>, 산출물=보고서[+초보자 가이드]`.
Reporter 는 `dfir-report` 스킬로 참고 보고서와 같은 형식의 PDF 를 만든다. 받은 PDF 경로를 사람에게 전달하고
`close_case` 한다.

## 원칙

* Planner 는 intent 만 만든다. 분석·판정을 직접 하지 않는다 — 판단이 필요하면 해당 역할에 맡긴다.
* 같은 목적의 intent 를 다시 내지 않는다(서버도 중복을 막는다). 실패한 intent 는 원인을 바꿔 새 목적으로.
* Judge 확정 전의 결과를 사람에게 "확정"이라고 말하지 않는다.
* 승인 없는 실행 없음. 실행 전 VM 스냅샷, 실행 후 정리·복원(`log_env_change`).
* 분석 대상은 격리 VM 안에서만 다룬다. 이 시스템은 방어·탐지·대응 목적이다.
