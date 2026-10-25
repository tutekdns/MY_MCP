---
name: dfir-report
description: Turn a DFIR orchestrator case (malware analysis, digital forensics, threat hunting) into the house-style Korean PDF report — 정밀 분석 보고서 and/or 초보자 실습 가이드 — via case bundle → report spec JSON → ReportLab PDF.
---

# DFIR 보고서 작성 (PDF)

오케스트레이터 케이스를 참고 보고서(Mustang Panda PlugX LNK · COPPERHEDGE · Gunra · GuLoader)와
같은 형식의 PDF 로 만든다. 표지·목차·머리말/꼬리말·표/그림 번호·콜아웃·흐름도는 스크립트가 처리하므로,
작성자는 **내용(spec JSON)** 에만 집중한다.

## 절차

1. **번들 내보내기** — `export_case_bundle(case_id, out_path="<case_dir>/bundle.json")`.
   `stats.findings_unverified` 나 `open_unknowns` 가 0이 아니면 Planner 에게 알리고, 그래도 진행하라는
   지시가 있으면 해당 항목을 "한계 및 추가 분석 권고"로 보낸다.
2. **초안 spec 생성**
   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/skills/dfir-report/scripts/bundle_to_spec.py" bundle.json -o report.json --template report
   ```
   표지표·확정 결과·근거표·타임라인·ATT&CK·IOC·판정 기록·환경 변경이 자동으로 채워지고,
   서술이 필요한 곳에는 `[TODO]` 콜아웃이 들어간다.
3. **서술 채우기** — `report.json` 을 편집한다. 형식은 `references/report_spec.md`.
   * 모든 `[TODO]` 를 실제 내용으로 바꾸거나 블록을 삭제한다.
   * 1장 Overview 의 `overview` 블록(노드·엣지·①~⑥ 단계)을 확정 결과로 채운다.
   * 각 결과 절은 "무엇을 봤나 → 어떻게 확인했나(도구·주소·오프셋) → 의미" 순서로 쓴다.
   * 캡처(`register_artifact` 로 등록된 screenshot/diagram)는 해당 결과 절에 이미 들어가 있다. 순서만 다듬는다.
   * 장 구성은 case_type 별 권장 구성을 따른다(참고 문서 '장 구성'). 해당 없는 장은 삭제한다.
4. **렌더링**
   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/skills/dfir-report/scripts/build_report.py" report.json -o "<케이스명>_분석보고서.pdf"
   ```
   `[TODO]` 가 남아 있으면 렌더링을 거부한다(초안 확인용은 `--allow-todo`).
5. **검수** — PDF 를 페이지 이미지로 열어(Read 의 pages) 다음을 확인한다:
   표지 넘침, 목차 페이지 번호, 표 잘림, 그림 캡션 번호, 코드 블록 줄바꿈, 빈 페이지.
   문제가 있으면 spec 을 고쳐 다시 렌더링한다.
6. **초보자 실습 가이드**(요청 시) — `--template guide` 로 2~5단계를 반복한다. 가이드는 경어체,
   `steps` → `code` → `check` 콜아웃 → `note` 콜아웃 패턴, "문제 해결 모음" 장을 포함한다.
   `footer_left` 를 `함께 보는 문서: <보고서 파일명>` 으로 둔다.

## 글꼴

Windows 에서는 맑은 고딕(malgun/malgunbd)과 굴림체(코드)를 자동으로 쓴다(참고 보고서와 동일).
그 외 환경에서는 `fonts/` 의 나눔고딕·나눔고딕코딩(OFL)을 쓰고, ①·※ 처럼 글꼴에 없는 기호는 `(1)`·`*` 로 바꾼다.
다른 글꼴은 `--fonts <dir>` 또는 `DFIR_REPORT_FONT_DIR`.

## 원칙

* Judge 가 확정(`confirmed`)한 결과만 본문 결론·요약·IOC "직접" 출처로 쓴다.
* 공개 보고서 내용은 출처와 날짜를 붙이고 "공개 보고서" 로 표시한다. 직접 검증하지 않은 것은 그렇게 쓴다.
* 그림·표 번호, 장·절 번호는 자동 — 텍스트에 직접 쓰지 않는다.
* 보고서에 넣는 캡처는 실제 도구 화면이어야 한다. 그리지 않은 것을 그렸다고 쓰지 않는다.
