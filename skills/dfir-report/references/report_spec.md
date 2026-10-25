# Report spec (JSON) — `build_report.py` input

```json
{
  "template": "report",            // "report" (정밀 분석 보고서) | "guide" (초보자 실습 가이드)
  "meta": { ... },
  "chapters": [ { "title": "...", "blocks": [ ... ] }, ... ]
}
```

## meta

| key | 설명 | 예 |
|---|---|---|
| `kicker` | 표지 상단 영문 한 줄 | `MALWARE ANALYSIS REPORT — APT / LNK DROPPER` |
| `title` | 표지 큰 제목 | `악성코드 정밀 분석 보고서` |
| `subtitle` | 표지 부제(굵게) | `Mustang Panda(추정) PlugX 체인 — 1단계 LNK 드로퍼` |
| `tagline` | 표지 설명 줄 목록 (1~2줄) | `["'…' 위장 · PowerShell … · DLL 사이드로딩", "정적 · 동적 · 위협 헌팅 … 종합 분석"]` |
| `pdf_title` | PDF 문서 속성 Title | |
| `header_left` | 본문 머리말 왼쪽 | `악성코드 분석 보고서 · <대상> · <미끼>` |
| `header_right` | 머리말 오른쪽 (기본: report=`TLP:AMBER · 내부 배포용`, guide=`교육·방어 목적 전용`) | |
| `footer_left` | 꼬리말 왼쪽 | `MD5 dd8219…` / guide: `함께 보는 문서: …분석보고서.pdf` |
| `disclaimer` | 표지 하단 회색 문구 | |
| `cover_table` | 표지 요약표 행 `[[항목, 내용], …]` | 분석 대상 · SHA-256 · 분류 · 패밀리/배후 · 미끼 · 위험도 · 분석 범위 · 분석 일자/환경 |
| `cover_table_header` | 기본 `["항목","내용"]` | |
| `cover_notice` | 표지 콜아웃 (guide 의 "[주의] 가장 중요한 규칙 3가지") | callout 블록과 같은 형식 |
| `report_outline` | 표지 "보고서 구성" 문장 (생략 시 장 제목에서 자동 생성; 장의 `short` 사용) | |
| `number_start` | 첫 장 번호 (guide 는 보통 0) | `1` |
| `toc_title` | 기본 `목 차` | |

## chapters

```json
{ "title": "정적 분석 — LNK 구조와 스크립트", "short": "정적 분석", "blocks": [...] }
{ "title": "LNK 파서 (분석에 사용한 코드)", "appendix": true, "blocks": [...] }   // → 부록 A.
{ "title": "용어 정리", "number": false, "blocks": [...] }                         // 번호 없음
```
* 각 장은 새 페이지에서 시작한다. 부록끼리는 같은 페이지를 공유할 수 있다.
* 장 번호(`1.`), 절 번호(`가.` `나.` …), 표/그림 번호(`[표 N]`, `[그림 N]`)는 **자동**이다. 텍스트에 직접 쓰지 않는다.

## blocks

| type | 필드 | 비고 |
|---|---|---|
| `p` | `text` | 본문. `**굵게**`, `` `코드` ``, `<b>`, `<br/>`, `<font color="#C0392B">` 허용 |
| `h2` | `text`, `number:false`(선택) | `가.` 자동 부여, 목차 2단계 |
| `h3` | `text`, `toc:true`(선택) | 번호 없는 소제목 (예: "핵심 결론", "조사 체크리스트") |
| `table` | `header`, `rows`, `caption`, `widths`(비율), `mono_cols`(고정폭 열 index), `font_size` | 해시·경로·주소 열은 `mono_cols` 로 |
| `code` | `text`, `caption`(선택), `font_size` | 긴 줄은 자동 줄바꿈(↳), 페이지 넘김 자동 |
| `bullets` | `items` | |
| `steps` | `items`, `start` | `1)` `2)` 번호 단계 (guide 실습 절차) |
| `callout` | `kind`, `title`, `lines`, `label`(선택) | kind: `warn`[주의] · `note`[알아두기] · `check`[확인 포인트] · `verdict`[판정] · `tip`[팁] |
| `image` | `path`, `caption`, `width`(0~1, 기본 0.92), `split`(기본 true) | 세로로 긴 캡처는 자동 분할 → 캡션 `(1/3)` |
| `flow` | `nodes:[{text,color}]`, `side:{title,items,from}`, `caption` | 세로 실행 흐름도. color: yellow·blue·green·red·gray·purple |
| `overview` | `title`, `nodes`, `edges`, `steps`, `note`, `source`, `caption`, `height` | 1장 Overview 그림 (아래) |
| `small` | `text` | 회색 작은 글씨 (그림 아래 범례 등) |
| `spacer` / `pagebreak` | `height` | |

### overview

```json
{"type":"overview","title":"Malware Operations Flow — …",
 "note":"※ ⑤·⑥ 및 C2 는 공개 보고서 기준",
 "nodes":[{"id":"atk","icon":"attacker","label":"Mustang Panda (추정)","accent":"red",
           "lines":["중국 연계 APT"],"col":1,"row":0.6}, …],
 "edges":[{"from":"atk","to":"del","style":"remote","label":"발송"},
          {"from":"vic","to":"tar","style":"exec","route":"ortho"}],
 "steps":[{"icon":"mail","text":"…"}, …],          // 오른쪽 ①~⑥ 카드 (최대 7개 권장)
 "source":"근거: …", "caption":"Overview — …"}
```
* 격자: `col` 0–2, `row` 0–3 (소수 허용). 공격자·C2 위쪽, 전달 왼쪽, 감염 PC 가운데, 생성 흔적 아래쪽이 기본 배치.
* edge `style`: `exec` 실선(실행 흐름) · `c2` 굵은 점선 양방향 · `remote` 가는 점선(전달/원격). `route:"ortho"` 는 꺾인선(트리).
* icon: `mail attacker c2 server victim host file doc db folder chip payload globe search refresh export key shield`.
* `accent:"red"` = 공격자 측(공격자·C2·악성 페이로드), 나머지는 남색.

## 장 구성 (case_type 별 권장)

**malware** (참고 보고서와 동일한 12장 + 부록)
1 Overview · 2 요약 · 3 분석 개요(대상·범위 / 도구 / 호스트 보호 및 안전 조치) · 4 기본 정보(파일·섹션·임포트·문자열·CAPA) · 5 정적 분석 · 6 난독화/암호화/복호화 상세 · 7 동적 분석(실험 설계 / 실험별 타임라인 / 프로세스 트리) · 8 위협 헌팅(YARA / Sysmon·EDR / 네트워크) · 9 위협 인텔리전스 연결 매칭(매칭표 / 귀속 판단 / ATT&CK) · 10 포렌식 관점 분석(아티팩트표 / 조사 체크리스트) · 11 IOC · 12 결론 및 대응 권고(즉시 조치 / 예방 / 추가 분석 권고 / 참고 자료) · 부록(분석 코드·IDA 주석·산출물 / 판정 기록 / 환경 변경과 복원)

**incident** (디지털 포렌식 중심)
1 Overview(공격 흐름) · 2 요약 · 3 조사 개요(범위·증거 목록·보관 연속성(Chain of Custody)·도구) · 4 통합 타임라인 · 5 초기 침투 · 6 실행·지속성 · 7 권한 상승·측면 이동 · 8 수집·유출 · 9 악성코드 분석(발견 시) · 10 위협 헌팅(전사 확산 여부) · 11 IOC · 12 결론 및 대응 권고 · 부록(아티팩트 원본 경로·해시 / 판정 기록 / 환경 변경)

**hunt** (가설 기반 위협 헌팅)
1 Overview · 2 요약 · 3 헌팅 가설과 범위 · 4 데이터 소스 · 5 헌팅 쿼리·규칙(YARA/Sigma/KQL) · 6 결과(적중·오탐 분석) · 7 확인된 침해(있을 때) · 8 ATT&CK 커버리지 · 9 IOC · 10 탐지 규칙 배포 권고 · 부록

**guide** 템플릿 (초보자 실습 가이드, `number_start: 0`)
0 이 샘플 분석은 무엇이 다른가(실습 흐름표) · 1 Overview · 2~N 실습 단계(각 장: `steps` 로 명령 → 코드 → `check` 콜아웃 → `note` 콜아웃) · 헌팅·TI·포렌식 · 문제 해결 모음(실제로 겪은 것) · 실습 정리 · 참고 자료

## 문체·표기 규칙 (참고 보고서 기준)

* report 는 평서체(`~이다`, `~하였다`), guide 는 경어체(`~합니다`, `~하세요`).
* 사실 출처를 항상 구분: 표의 `출처`/`확인` 열에 **직접**(이번 분석에서 확인) vs **공개 보고서** vs **추정**.
* 귀속은 "추정 + 신뢰도(낮음/중간/높음)"로만 쓴다. 근거 표와 한계 행을 함께 둔다.
* 네트워크 IOC 는 디펭(`coastallasercompany[.]com`, `hxxps://`). 해시는 전체 길이로, 본문에서는 앞뒤만(`a95e3857…726d`).
* 시간은 UTC 로 표기하고 표 머리에 `(UTC)` 를 쓴다.
* 숫자는 단위와 함께(`1,511,424 B`, `9.2초`). 오프셋은 16진(`0x578`).
* 그림은 반드시 실제 도구 화면 캡처나 데이터로 그린 도식이다. 확인하지 않은 내용을 그림으로 만들지 않는다.
* Judge 가 `confirmed` 로 판정하지 않은 결과는 본문 결론에 쓰지 않는다. 미확정·기각 항목은 "한계 및 추가 분석 권고"와 부록 판정 기록에만 둔다.
