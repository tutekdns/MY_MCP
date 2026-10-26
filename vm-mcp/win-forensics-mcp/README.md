# win-forensics-mcp

분석 VM(FlareVM) **안에서** 돌아가는 Windows 전용·읽기 전용 디지털 포렌식 MCP 서버.
Eric Zimmerman 도구, Hayabusa, Chainsaw, Volatility 3 를 감싸고, 결과를 CSV 로 남기며
오케스트레이터 타임라인(`add_timeline_events`) 형식으로 바로 변환한다.

```
호스트 Claude Code ──HTTP (호스트 전용망, 방화벽: 호스트 IP만)──▶ VM :8091  win-forensics-mcp
                                                                    ├─ EZ Tools (11종)
                                                                    ├─ Hayabusa · Chainsaw (+ Sigma)
                                                                    └─ Volatility 3 (+ 오프라인 심볼)
```

## 도구 (10개)

| 도구 | 하는 일 |
|---|---|
| `forensics_tools_status` | 설치된 도구·경로·출력 위치 확인 (먼저 호출) |
| `evidence_register` | 작업 전 증거 해시(SHA-256/SHA-1/MD5)·크기 기록 → 보관 연속성 로그 `_evidence.jsonl` |
| `evidence_verify` | 끝날 때 재해시 — 증거가 바뀌지 않았음을 증명 |
| `ez_parse` | MFTECmd · PECmd · AmcacheParser · AppCompatCacheParser · EvtxECmd · RECmd · LECmd · JLECmd · SBECmd · SrumECmd · RBCmd |
| `hayabusa_timeline` | EVTX → Sigma 기반 탐지 타임라인 CSV (최소 레벨 지정) |
| `chainsaw_hunt` | EVTX → Sigma + Chainsaw 규칙 헌팅 CSV |
| `volatility_run` | 메모리 이미지 → 허용 목록 플러그인(pslist·pstree·cmdline·netscan·malfind·svcscan·registry.* 등), JSON + CSV |
| `list_runs` | 케이스별 실행 이력 |
| `csv_query` | 결과 CSV 필터·정렬·페이지 조회 (정규식 where, contains) |
| `csv_to_timeline` | 결과 CSV → UTC 타임라인 행. 프리셋: PECmd · MFTECmd · EvtxECmd · Amcache · ShimCache · LECmd · JLECmd · RBCmd · Hayabusa · Chainsaw |

## 안전 설계

* 증거는 **수정·실행하지 않는다.** 출력은 `DFIR_FORENSICS_OUT\<케이스>\<시각>_<도구>\` 새 폴더에만 쓰고,
  증거 폴더 안에 출력하려 하면 거부한다.
* `DFIR_EVIDENCE_ROOTS`(기본 `E:\evidence`) 밖의 경로는 거부한다. `csv_query`/`csv_to_timeline` 은 출력 폴더 안의 파일만 읽는다.
* 명령은 `tools.json` 템플릿으로 인자 목록을 만들어 실행한다(셸 없음). 추가 인자는 도구별 허용 목록만, Volatility 는 허용
  플러그인·허용 인자 패턴만 받는다.
* 실패 사유(경로 거부, 허용 안 된 인자 등)는 에이전트가 고칠 수 있게 메시지 그대로 돌려준다.
* 실행할 때마다 `_command.txt`·`_stdout.txt`·`_stderr.txt`·`_summary.json` 을 남겨 재현할 수 있다.

## 설치

보통은 저장소 루트의 `install.ps1` 하나로 끝난다(FLARE-VM·REA 등과 함께 VM 안에 설치되고 MCP 허브로 연결됨). 이미 있는 분석 VM 에 이 서버만 따로 붙일 때:

1. **호스트(인터넷 O):** `fetch_on_host.ps1 -Dest <폴더>` — EZ Tools(.NET 9) + .NET 9 런타임, Hayabusa, Chainsaw,
   Sigma 규칙, Python wheel(mcp·volatility3), Volatility 심볼(약 1GB, `-SkipSymbols` 로 생략 가능)을 받고 `SHA256SUMS.txt` 작성.
2. **VM 으로 복사** — WinRM(`Copy-Item -ToSession`) 또는 FlareVM MCP `upload_file`.
3. **VM(관리자):** `install_in_vm.ps1 -Bundle <폴더> -BindIP <VM IP> -HostIP <호스트 IP> -AutoStart -FakeNetIni <default.ini>`
   — 해시 검증 → 도구 설치 → 오프라인 pip → 방화벽(호스트 IP만) → 부팅 시 자동 시작 → FakeNet 예외(445·5985·8091).
4. **호스트:** `claude mcp add --scope user --transport http win-forensics http://<VM IP>:8091/mcp`

`tools.json` 의 Hayabusa·Chainsaw 인자 템플릿은 버전에 따라 다를 수 있으니 `--help` 로 확인한다.
`["플래그", "{값}"]` 형태는 값이 비면 통째로 빠지는 선택 인자다.

## 환경 변수

| 변수 | 기본값 |
|---|---|
| `DFIR_FORENSICS_OUT` | `C:\dfir\out` |
| `DFIR_EVIDENCE_ROOTS` | (설치 시 `E:\evidence`) — `;` 로 여러 개 |
| `DFIR_TOOLS` | `C:\dfir\tools` |
| `DFIR_FORENSICS_TOOLS` | 서버 옆 `tools.json` |
