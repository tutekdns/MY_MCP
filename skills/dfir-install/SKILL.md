---
name: dfir-install
description: Guided installation of the DFIR analysis environment — asks the user for the required values (VMX path, VM account, IDA Pro, FLARE-VM server MCP repo …), checks the prerequisites with them, then runs or hands over the one-shot install.ps1 that sets up the host and turns a clean Windows VM into FLARE-VM with REA, forensics, IDA Pro and x64dbg MCP servers. Use when the user asks to install or set up this environment.
---

# DFIR 분석 환경 설치 (대화형)

사용자에게 필요한 값을 물어보고 `install.ps1` 실행까지 안내한다. 설치 스크립트가 하는 일은 README 의 "설치 과정" 표와 같다.

## 1. 설치 전 준비 확인

아래 항목을 사용자에게 **체크리스트로 보여주고 하나씩 확인**한다(AskUserQuestion 이 있으면 multiSelect 로).
준비되지 않은 항목이 있으면 방법을 안내하고, 준비가 끝난 뒤 다음 단계로 간다.

| # | 항목 | 미준비 시 |
|---|---|---|
| 1 | 호스트에 VMware Workstation 설치 (vmrun 포함) | 설치 후 진행 |
| 2 | Windows 10/11 VM 생성, VMware Tools 설치, 계정 이름에 공백·특수문자 없음 | 준비 후 진행 |
| 3 | VM 에서 **Windows Defender 실시간 보호 + 변조 보호(Tamper Protection) 끄기** | 필수 — FLARE-VM 이 설치를 거부함. 설정 › 개인 정보 및 보안 › Windows 보안 › 바이러스 및 위협 방지 › 설정 관리 |
| 4 | VM 에서 Windows Update 끄기 (권장) | 경고만 하고 진행 |
| 5 | VM 에 **IDA Pro 설치** (선택) | 진행 가능 — IDA Pro MCP 설치는 건너뛰고, REA 의 네이티브 바이너리 분석이 제한된다고 알린다 |
| 6 | VMware 에 Host-only 네트워크(VMnet1)가 있음 | 가상 네트워크 편집기에서 확인 |
| 7 | 디스크 여유 (VM 60GB+, 호스트 번들 약 2GB) | 경고 |
| 8 | 호스트에 **WSL + Kali** 설치 후 한 번 실행(리눅스 사용자 생성) | FLARE-VM MCP 에 필수. `wsl --install -d kali-linux` → 첫 실행에서 사용자 만들기. 원치 않으면 `-SkipFlareVmMcp` |

VM 네트워크는 설치 중 NAT 여야 하지만, 스크립트가 자동으로 NAT 로 바꾸고 끝나면 Host-only 로 되돌린다 — 사용자가 바꿀 필요 없다고 알린다.

## 2. 값 받기

한 번에 최대 4개씩 묻는다. 기본값이 있는 항목은 기본값을 첫 선택지로 둔다.

| 값 | 필수 | 설명 / 기본값 |
|---|---|---|
| VMX 경로 | 필수 | VM 의 `.vmx` 전체 경로 |
| VM 계정 | 필수 | VM 로컬 관리자 계정 이름. **비밀번호는 묻지 않는다** — 스크립트 실행 중 창에서 사용자가 직접 입력 |
| IDA Pro 경로 | 선택 | VM 안의 IDA 설치 폴더. 비우면 자동 탐색, 미설치면 IDA Pro MCP 건너뜀 |
| FLARE-VM MCP | 선택 | 기본 `https://github.com/zixuantemp/flarevm-mcp` 를 WSL `kali-linux` 에 설치. 다른 배포판이면 `-WslDistro` |
| 증거 폴더 | 선택 | 포렌식 MCP 가 읽을 VM 안 경로, 기본 `E:\evidence` |
| Volatility 심볼 | 선택 | 약 1GB. 메모리 분석을 안 하면 `-SkipSymbols` |
| x64dbg MCP | 선택 | 기본 설치. 원치 않으면 `-SkipX64dbg` |

## 3. 명령 만들기와 실행

1. 저장소가 없으면 먼저 받게 한다: `git clone https://github.com/tutekdns/MY_MCP.git` → `cd MY_MCP`
2. 받은 값으로 명령을 만든다. 경로는 **작은따옴표**로 감싼다(`$` 가 들어간 경로 보호).
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1 -VmxPath '<VMX 경로>' -GuestUser '<VM 계정>' [-IdaDir '<IDA 경로>'] [-WslDistro '<배포판>'] [-EvidenceRoots '<증거 폴더>'] [-SkipSymbols] [-SkipX64dbg] [-SkipFlareVmMcp]
   ```
3. 실행 방법을 고른다.
   * 이 세션에 Windows 호스트의 셸이 있으면(Claude Code on Windows 등): 명령을 보여주고 **확인을 받은 뒤**
     `Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-ExecutionPolicy','Bypass','-File','<저장소>\install.ps1', ...`
     로 관리자 창을 연다(호스트 UAC 창 1회). 스크립트가 VM 계정 비밀번호를 묻는 창을 띄운다.
   * 셸이 없으면: 명령을 그대로 복사할 수 있게 주고, **관리자 PowerShell** 에서 저장소 폴더로 이동해 실행하라고 안내한다.
4. 사용자에게 알려 둘 것
   * FLARE-VM 설치는 보통 **몇 시간** 걸리고 VM 이 여러 번 재부팅된다 — 창을 닫지 말 것.
   * VM 화면에 관리자 승인(UAC) 창이 한 번 뜰 수 있다 — "예".
   * 중간에 멈추면 같은 명령을 다시 실행하면 된다 (끝난 단계는 건너뜀).

## 4. 설치 후

1. 사용자가 출력 마지막 부분(`[ 6]` 이후 OK/!! 줄)을 붙여 주면 실패·건너뜀 항목을 설명하고 해결책을 안내한다.
   VM 쪽 상세 결과는 VM 안 `C:\dfir\install_summary.json`, 로그는 `C:\dfir\*.log`.
2. Claude Desktop 을 다시 시작하라고 안내한다. 등록되는 MCP: `flarevm-mcp`(WSL), `dfir-orchestrator`, `vm-rea`,
   `vm-win-forensics`, `vm-ida`(IDA 있을 때), `vm-x64dbg`. FLARE-VM MCP 로 샘플을 VM 에 넣으려면 호스트
   `바탕화면\flarevm_upload` 에 두라고 알려 준다.
3. 분석은 `/dfir-orchestration` 으로 시작한다.

## 원칙

* VM 계정 비밀번호를 채팅으로 받지 않는다. 스크립트 창에서만 입력하게 한다.
* 사용자가 준비 항목 3(Defender·변조 보호)을 끄지 않았다면 설치를 시작하지 않는다.
* 명령을 실행하기 전에 항상 완성된 명령을 보여주고 확인을 받는다.
