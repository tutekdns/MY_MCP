#!/usr/bin/env python3
"""
win-forensics-mcp — Windows-only, read-only digital forensics MCP server.

Runs INSIDE the isolated analysis VM (FlareVM) next to the evidence and wraps:
  * Eric Zimmerman's tools : MFTECmd, PECmd, AmcacheParser, AppCompatCacheParser, EvtxECmd,
                             RECmd, LECmd, JLECmd, SBECmd, SrumECmd, RBCmd
  * Hayabusa               : EVTX fast-forensics timeline (Sigma-based)
  * Chainsaw               : EVTX hunting with Sigma + Chainsaw rules
  * Volatility 3           : memory image analysis (allow-listed plugins)

Design rules
  * Evidence is never modified or executed. Tools only parse it; every output goes to a
    fresh run folder under DFIR_FORENSICS_OUT (default C:\\dfir\\out). Writing into an
    evidence folder is refused.
  * Commands are built as argument lists from templates in tools.json — no shell, no
    user-supplied flags beyond allow-listed plugin arguments.
  * Results come back as summaries (row counts, columns, sample rows, CSV paths) and can be
    queried with csv_query or converted with csv_to_timeline into the orchestrator's
    add_timeline_events format.

Run (inside the VM):
  python win_forensics_mcp.py                                   # stdio
  python win_forensics_mcp.py --transport streamable-http --host <VM host-only IP> --port 8091
Config: tools.json next to this file (or DFIR_FORENSICS_TOOLS).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

try:  # mcp SDK 1.x
    from mcp.server.fastmcp import FastMCP
    _SDK = 1
except ModuleNotFoundError:  # mcp SDK 2.x
    from mcp.server.mcpserver import MCPServer as FastMCP
    _SDK = 2

HERE = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("DFIR_FORENSICS_TOOLS", HERE / "tools.json"))
OUT_ROOT = Path(os.environ.get("DFIR_FORENSICS_OUT", r"C:\dfir\out"))
EVIDENCE_ROOTS = [Path(p) for p in os.environ.get("DFIR_EVIDENCE_ROOTS", "").split(";") if p]
MAX_SAMPLE_ROWS = 20
CREATE_NO_WINDOW = 0x08000000

csv.field_size_limit(2**31 - 1)

mcp = FastMCP(
    "win-forensics",
    instructions=(
        "Read-only Windows digital forensics on evidence copies inside the analysis VM. "
        "Register evidence first (evidence_register: hashes before work), run a parser, then "
        "read results with csv_query and convert to timeline rows with csv_to_timeline. "
        "Outputs go to per-run folders; evidence is never modified or executed."
    ),
)


# Expected failures (bad argument, refused path, missing file) must reach the agent with their
# message so it can correct itself. SDK 2.x only forwards ToolError text; anything else becomes
# a generic "Error executing tool". Every tool is registered through _tool() for that reason.
try:
    from mcp.server.mcpserver.exceptions import ToolError
except ModuleNotFoundError:  # SDK 1.x
    from mcp.server.fastmcp.exceptions import ToolError
import functools as _functools


def _tool():
    def deco(fn):
        @_functools.wraps(fn)
        def wrapper(*a, **kw):
            try:
                return fn(*a, **kw)
            except ToolError:
                raise
            except (ValueError, PermissionError, FileNotFoundError, KeyError, RuntimeError) as e:
                raise ToolError(f"{type(e).__name__}: {e}") from e
        return mcp.tool()(wrapper)
    return deco


# =============================================================================== config
def load_config() -> dict:
    if not CONFIG_PATH.exists():
        raise RuntimeError(f"config not found: {CONFIG_PATH} (copy tools.example.json → tools.json)")
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return cfg


def tool_path(name: str) -> Path:
    cfg = load_config()
    t = cfg["tools"].get(name)
    if not t:
        raise ValueError(f"tool '{name}' not configured in {CONFIG_PATH.name}")
    p = Path(os.path.expandvars(t["path"]))
    if not p.exists():
        raise FileNotFoundError(f"{name} not found at {p} — run forensics_tools_status")
    return p


def template(name: str, key: str = "args") -> list[str]:
    return list(load_config()["tools"][name].get(key, []))


# =============================================================================== helpers
def _now_tag() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:60] or "run"


def _resolve_evidence(path: str, kind: str = "any") -> Path:
    p = Path(path)
    if not p.is_absolute():
        raise ValueError("evidence path must be absolute")
    p = p.resolve()
    if not p.exists():
        raise FileNotFoundError(f"evidence not found: {p}")
    if kind == "file" and not p.is_file():
        raise ValueError(f"expected a file: {p}")
    if kind == "dir" and not p.is_dir():
        raise ValueError(f"expected a directory: {p}")
    if EVIDENCE_ROOTS and not any(_is_within(p, r) for r in EVIDENCE_ROOTS):
        raise PermissionError(f"{p} is outside DFIR_EVIDENCE_ROOTS {EVIDENCE_ROOTS}")
    return p


def _is_within(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _new_run_dir(case: str, label: str, evidence: Path | None) -> Path:
    d = OUT_ROOT / _safe_name(case or "default") / f"{_now_tag()}_{_safe_name(label)}"
    if evidence is not None:
        ev_dir = evidence if evidence.is_dir() else evidence.parent
        if _is_within(d, ev_dir):
            raise PermissionError("output folder would be inside the evidence folder — refused")
    d.mkdir(parents=True, exist_ok=False)
    return d


def _fill(args: list, **values) -> list[str]:
    """Expand a tools.json argument template.
    A plain string token is always kept; a list token (e.g. ["-s", "{symbols}"]) is an optional
    group, dropped entirely when any placeholder in it has no (or an empty) value."""
    def sub(tok: str) -> str | None:
        for k, v in values.items():
            tok = tok.replace("{" + k + "}", str(v) if v not in (None, "") else "\0")
        if "\0" in tok or re.search(r"\{[a-z_]+\}", tok):
            return None
        return tok

    out: list[str] = []
    for t in args:
        if isinstance(t, list):
            group = [sub(x) for x in t]
            if all(g is not None for g in group):
                out += group
        else:
            g = sub(t)
            if g is None:
                raise ValueError(f"required template value missing in {t!r}")
            out.append(g)
    return out


def _run(cmd: list[str], run_dir: Path, timeout: int) -> dict:
    t0 = time.time()
    kw: dict[str, Any] = {}
    if os.name == "nt":
        kw["creationflags"] = CREATE_NO_WINDOW
    try:
        p = subprocess.run(cmd, cwd=str(run_dir), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, **kw)
        rc, so, se = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, so, se = -1, (e.stdout or "") if isinstance(e.stdout, str) else "", f"TIMEOUT after {timeout}s"
    (run_dir / "_command.txt").write_text(subprocess.list2cmdline(cmd), encoding="utf-8")
    (run_dir / "_stdout.txt").write_text(so or "", encoding="utf-8")
    (run_dir / "_stderr.txt").write_text(se or "", encoding="utf-8")
    return {"returncode": rc, "seconds": round(time.time() - t0, 1),
            "stdout_tail": (so or "")[-1500:], "stderr_tail": (se or "")[-1500:]}


def _csv_summary(path: Path, sample: int = 5) -> dict:
    rows, header, first = 0, [], []
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        r = csv.reader(f)
        header = next(r, [])
        for row in r:
            rows += 1
            if len(first) < sample:
                first.append(dict(zip(header, row)))
    return {"csv": str(path), "rows": rows, "columns": header, "sample": first}


def _summarize_run(run_dir: Path, result: dict) -> dict:
    csvs = sorted(p for p in run_dir.rglob("*.csv"))
    jsons = sorted(p for p in run_dir.rglob("*.json") if not p.name.startswith("_"))
    out = {"run_dir": str(run_dir), **result,
           "outputs": [_csv_summary(p) for p in csvs[:30]],
           "other_files": [str(p) for p in jsons[:30]]}
    (run_dir / "_summary.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def _sha(path: Path) -> dict:
    h256, h1, hmd5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h256.update(chunk)
            h1.update(chunk)
            hmd5.update(chunk)
    return {"sha256": h256.hexdigest(), "sha1": h1.hexdigest(), "md5": hmd5.hexdigest()}


# =============================================================================== status / evidence
@_tool()
def forensics_tools_status() -> dict:
    """Which forensic tools are configured and present (paths, versions where cheap), output
    root, evidence roots, and the Volatility symbol folder. Call this first."""
    cfg = load_config()
    tools = {}
    for name, t in cfg["tools"].items():
        p = Path(os.path.expandvars(t["path"]))
        tools[name] = {"path": str(p), "present": p.exists(), "group": t.get("group", "")}
    return {"platform": sys.platform, "config": str(CONFIG_PATH), "out_root": str(OUT_ROOT),
            "evidence_roots": [str(r) for r in EVIDENCE_ROOTS], "tools": tools,
            "volatility_symbols": cfg.get("volatility", {}).get("symbols_dir"),
            "chainsaw_rules": cfg.get("chainsaw", {})}


@_tool()
def evidence_register(path: str, case: str, note: str = "") -> dict:
    """Hash an evidence file (or every file in a folder, up to 500) BEFORE analysis and record
    it in <out_root>/<case>/_evidence.jsonl (chain of custody). Returns hashes and sizes.
    Feed the result to the orchestrator: upsert_entity(kind=disk_image|memory_image|log_source)."""
    p = _resolve_evidence(path)
    files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file())[:500]
    recs = []
    for f in files:
        st = f.stat()
        recs.append({"path": str(f), "size": st.st_size, **_sha(f),
                     "mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(),
                     "read_only_attr": not os.access(f, os.W_OK)})
    log_dir = OUT_ROOT / _safe_name(case)
    log_dir.mkdir(parents=True, exist_ok=True)
    with open(log_dir / "_evidence.jsonl", "a", encoding="utf-8") as fh:
        for r in recs:
            fh.write(json.dumps({**r, "registered_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                                 "note": note}, ensure_ascii=False) + "\n")
    return {"count": len(recs), "files": recs[:50], "custody_log": str(log_dir / "_evidence.jsonl")}


@_tool()
def evidence_verify(case: str) -> dict:
    """Re-hash every registered evidence file and report any change since registration
    (run at the end of the investigation — proves the evidence was not modified)."""
    log = OUT_ROOT / _safe_name(case) / "_evidence.jsonl"
    if not log.exists():
        return {"error": "no evidence registered for this case"}
    first: dict[str, dict] = {}
    for line in log.read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        first.setdefault(r["path"], r)
    report = []
    for path, r in first.items():
        p = Path(path)
        if not p.exists():
            report.append({"path": path, "status": "missing"})
            continue
        now = _sha(p)
        report.append({"path": path, "status": "unchanged" if now["sha256"] == r["sha256"] else "CHANGED",
                       "sha256": now["sha256"]})
    return {"files": len(report), "changed": [x for x in report if x["status"] != "unchanged"], "report": report}


# =============================================================================== Eric Zimmerman tools
EZ = {  # tool → (input kind, input flag)
    "MFTECmd": ("file", "-f"), "PECmd": ("any", None), "AmcacheParser": ("file", "-f"),
    "AppCompatCacheParser": ("file", "-f"), "EvtxECmd": ("any", None), "RECmd": ("any", None),
    "LECmd": ("any", None), "JLECmd": ("any", None), "SBECmd": ("dir", "-d"),
    "SrumECmd": ("file", "-f"), "RBCmd": ("any", None),
}
EZ_HELP = {
    "MFTECmd": "$MFT / $J(UsnJrnl) / $LogFile / $Boot → 파일 생성·수정·삭제, $SI vs $FN(타임스톰핑)",
    "PECmd": "Prefetch(.pf) → 실행 파일·실행 횟수·마지막 8회 실행 시각·로드한 파일",
    "AmcacheParser": "Amcache.hve → 실행·설치 흔적, SHA1",
    "AppCompatCacheParser": "SYSTEM 하이브 → ShimCache(AppCompatCache) 실행 흔적",
    "EvtxECmd": "EVTX → 맵 기반 정규화 (4624/4688/7045/Sysmon/PowerShell 4104 …)",
    "RECmd": "레지스트리 하이브 → 배치 파일(.reb) 기준 키 추출 (Run 키·서비스·UserAssist·BAM …)",
    "LECmd": "LNK 바로가기 → 대상 경로·볼륨·MAC·시각",
    "JLECmd": "JumpList → 최근 연 파일·앱",
    "SBECmd": "ShellBags(NTUSER/UsrClass 하이브 폴더) → 열어 본 폴더",
    "SrumECmd": "SRUDB.dat(+SOFTWARE) → 앱별 네트워크·리소스 사용량",
    "RBCmd": "휴지통 $I 파일 → 삭제된 파일 원래 경로·삭제 시각",
}


@_tool()
def ez_parse(tool: str, evidence_path: str, case: str, extra: dict | None = None,
             timeout: int = 1800) -> dict:
    """Run one of Eric Zimmerman's parsers on an evidence file/folder and return CSV summaries.
    tool: MFTECmd | PECmd | AmcacheParser | AppCompatCacheParser | EvtxECmd | RECmd | LECmd |
          JLECmd | SBECmd | SrumECmd | RBCmd
    extra (allow-listed only): {"batch": "<.reb path>"} for RECmd, {"software_hive": "<path>"}
    for SrumECmd, {"maps": "<maps dir>"} for EvtxECmd.
    Folder input uses -d, file input uses -f automatically."""
    if tool not in EZ:
        raise ValueError(f"tool must be one of {sorted(EZ)} — {EZ_HELP}")
    kind, flag = EZ[tool]
    ev = _resolve_evidence(evidence_path, kind if kind != "any" else "any")
    flag = flag or ("-d" if ev.is_dir() else "-f")
    run_dir = _new_run_dir(case, tool, ev)
    cmd = [str(tool_path(tool)), flag, str(ev), "--csv", str(run_dir)]
    extra = extra or {}
    allowed = {"RECmd": {"batch": "--bn"}, "SrumECmd": {"software_hive": "-r"}, "EvtxECmd": {"maps": "--maps"}}
    for k, v in extra.items():
        if k not in allowed.get(tool, {}):
            raise ValueError(f"extra '{k}' not allowed for {tool}; allowed: {allowed.get(tool, {})}")
        cmd += [allowed[tool][k], str(_resolve_evidence(v) if k != "batch" else Path(v))]
    if tool == "RECmd" and "batch" not in extra:
        default_batch = load_config()["tools"]["RECmd"].get("default_batch")
        if default_batch:
            cmd += ["--bn", os.path.expandvars(default_batch)]
    res = _run(cmd + template(tool, "extra_args"), run_dir, timeout)
    return _summarize_run(run_dir, res) | {"tool": tool, "what": EZ_HELP[tool]}


# =============================================================================== EVTX hunting
@_tool()
def hayabusa_timeline(evtx_path: str, case: str, min_level: str = "low", timeout: int = 3600) -> dict:
    """Hayabusa csv-timeline over an EVTX file or folder (Sigma + Hayabusa rules) → one CSV of
    detections with Timestamp, Computer, Channel, EventID, Level, RuleTitle, Details.
    min_level: informational | low | medium | high | critical."""
    _check_level(min_level)
    ev = _resolve_evidence(evtx_path)
    run_dir = _new_run_dir(case, "hayabusa", ev)
    out_csv = run_dir / "hayabusa_timeline.csv"
    args = _fill(template("Hayabusa"), input_flag="-d" if ev.is_dir() else "-f", input=str(ev),
                 output=str(out_csv), min_level=min_level)
    res = _run([str(tool_path("Hayabusa"))] + args, run_dir, timeout)
    return _summarize_run(run_dir, res) | {"tool": "Hayabusa"}


@_tool()
def chainsaw_hunt(evtx_path: str, case: str, timeout: int = 3600) -> dict:
    """Chainsaw hunt over EVTX with the configured Sigma rules + mapping and Chainsaw rules
    → CSV files per detection group in the run folder."""
    ev = _resolve_evidence(evtx_path)
    run_dir = _new_run_dir(case, "chainsaw", ev)
    c = load_config().get("chainsaw", {})
    args = _fill(template("Chainsaw"), input=str(ev), output=str(run_dir),
                 sigma=os.path.expandvars(c.get("sigma_dir", "")),
                 mapping=os.path.expandvars(c.get("mapping", "")),
                 rules=os.path.expandvars(c.get("rules_dir", "")))
    res = _run([str(tool_path("Chainsaw"))] + args, run_dir, timeout)
    return _summarize_run(run_dir, res) | {"tool": "Chainsaw"}


def _check_level(level: str):
    if level not in ("informational", "low", "medium", "high", "critical"):
        raise ValueError("min_level must be informational|low|medium|high|critical")


# =============================================================================== memory
VOL_PLUGINS = {
    "windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline",
    "windows.envars", "windows.dlllist", "windows.ldrmodules", "windows.handles", "windows.getsids",
    "windows.privileges", "windows.sessions", "windows.svcscan", "windows.netscan", "windows.netstat",
    "windows.malfind", "windows.vadinfo", "windows.filescan", "windows.mutantscan", "windows.modules",
    "windows.modscan", "windows.driverscan", "windows.callbacks", "windows.ssdt", "windows.threads",
    "windows.registry.hivelist", "windows.registry.printkey", "windows.registry.userassist",
    "windows.scheduled_tasks", "windows.shimcachemem", "windows.amcache", "windows.hollowprocesses",
    "windows.suspicious_threads", "windows.dumpfiles", "windows.memmap", "windows.pedump",
}
VOL_ARG_RE = re.compile(r"^--?(pid|offset|key|virtaddr|physaddr|dump|recurse|address|base)(=[\w.\\:/-]+)?$|^[\w.\\:/-]+$")


@_tool()
def volatility_run(memory_image: str, plugin: str, case: str, plugin_args: list[str] | None = None,
                   timeout: int = 3600) -> dict:
    """Volatility 3 on a memory image (offline symbols from tools.json). plugin must be in the
    allow-list (pslist, pstree, psscan, cmdline, netscan, malfind, dlllist, handles, svcscan,
    filescan, mutantscan, registry.*, scheduled_tasks, dumpfiles, pedump …, prefix 'windows.').
    plugin_args: only --pid/--offset/--key/--virtaddr/--physaddr/--dump/--recurse/--address/--base
    style tokens. Output: JSON rows saved as <plugin>.json plus a CSV copy for csv_query.
    Dump plugins write only into the run folder."""
    if not plugin.startswith("windows."):
        plugin = "windows." + plugin
    if plugin not in VOL_PLUGINS:
        raise ValueError(f"plugin not allowed: {plugin}. allowed: {sorted(VOL_PLUGINS)}")
    for a in plugin_args or []:
        if not VOL_ARG_RE.match(a):
            raise ValueError(f"plugin argument not allowed: {a}")
    img = _resolve_evidence(memory_image, "file")
    run_dir = _new_run_dir(case, plugin, img)
    vcfg = load_config().get("volatility", {})
    args = _fill(template("Volatility3"), image=str(img), output_dir=str(run_dir),
                 symbols=os.path.expandvars(vcfg.get("symbols_dir", "")))
    cmd = [str(tool_path("Volatility3"))] + args + [plugin] + (plugin_args or [])
    res = _run(cmd, run_dir, timeout)
    raw = (run_dir / "_stdout.txt").read_text(encoding="utf-8", errors="replace")
    rows = _vol_json_rows(raw)
    if rows is not None:
        (run_dir / f"{plugin}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        if rows:
            cols = sorted({k for r in rows for k in r if k != "__children"})
            with open(run_dir / f"{plugin}.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k) for k in cols})
    return _summarize_run(run_dir, res) | {"tool": "Volatility3", "plugin": plugin,
                                            "rows": len(rows) if rows is not None else None}


def _vol_json_rows(raw: str) -> list[dict] | None:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    flat: list[dict] = []

    def walk(items, depth=0):
        for it in items:
            kids = it.pop("__children", []) if isinstance(it, dict) else []
            if isinstance(it, dict):
                it["_depth"] = depth
                flat.append(it)
            walk(kids, depth + 1)

    walk(data if isinstance(data, list) else [data])
    return flat


# =============================================================================== results
@_tool()
def list_runs(case: str) -> list[dict]:
    """List previous runs for a case (run folder, tool, outputs, return code)."""
    base = OUT_ROOT / _safe_name(case)
    out = []
    for s in sorted(base.glob("*/_summary.json")):
        d = json.loads(s.read_text(encoding="utf-8"))
        out.append({"run_dir": d["run_dir"], "tool": d.get("tool"), "returncode": d.get("returncode"),
                    "csvs": [(o["csv"], o["rows"]) for o in d.get("outputs", [])]})
    return out


@_tool()
def csv_query(csv_path: str, where: dict | None = None, contains: str | None = None,
              columns: list[str] | None = None, offset: int = 0, limit: int = 50,
              sort_by: str | None = None) -> dict:
    """Read rows from a result CSV (only files under the output root).
    where: {"column": "regex"} (all must match, case-insensitive); contains: substring in any
    column; columns: subset to return; sort_by: column name (prefix '-' for descending)."""
    p = Path(csv_path).resolve()
    if not _is_within(p, OUT_ROOT):
        raise PermissionError("csv_query reads only result files under the output root")
    pats = {k: re.compile(v, re.I) for k, v in (where or {}).items()}
    needle = contains.lower() if contains else None
    matched: list[dict] = []
    total = 0
    with open(p, newline="", encoding="utf-8-sig", errors="replace") as f:
        r = csv.DictReader(f)
        header = r.fieldnames or []
        for row in r:
            total += 1
            if pats and not all(k in row and pats[k].search(row[k] or "") for k in pats):
                continue
            if needle and not any(needle in (v or "").lower() for v in row.values()):
                continue
            matched.append(row)
    if sort_by:
        key = sort_by.lstrip("-")
        matched.sort(key=lambda x: x.get(key) or "", reverse=sort_by.startswith("-"))
    page = matched[offset: offset + min(limit, 500)]
    if columns:
        page = [{c: r.get(c) for c in columns} for r in page]
    return {"csv": str(p), "columns": header, "total_rows": total, "matched": len(matched),
            "offset": offset, "rows": page}


TIMELINE_PRESETS = {
    "PECmd": {"ts": ["LastRun"], "event": ["ExecutableName"], "detail": ["RunCount", "SourceFilename"], "source": "Prefetch"},
    "MFTECmd": {"ts": ["Created0x10", "LastModified0x10"], "event": ["FileName"], "detail": ["ParentPath", "FileSize"], "source": "$MFT"},
    "EvtxECmd": {"ts": ["TimeCreated"], "event": ["EventId", "MapDescription"], "detail": ["PayloadData1", "PayloadData2", "ExecutableInfo"], "source": "EVTX", "host": "Computer"},
    "AmcacheParser": {"ts": ["FileKeyLastWriteTimestamp", "KeyLastWriteTimestamp"], "event": ["FullPath", "Name"], "detail": ["SHA1"], "source": "Amcache"},
    "AppCompatCacheParser": {"ts": ["LastModifiedTimeUTC"], "event": ["Path"], "detail": ["Executed"], "source": "ShimCache"},
    "LECmd": {"ts": ["SourceCreated", "TargetCreated"], "event": ["LocalPath", "TargetIDAbsolutePath"], "detail": ["SourceFile"], "source": "LNK"},
    "JLECmd": {"ts": ["LastModified", "SourceModified"], "event": ["LocalPath", "Path"], "detail": ["AppIdDescription"], "source": "JumpList"},
    "RBCmd": {"ts": ["DeletedOn"], "event": ["FileName"], "detail": ["FileSize"], "source": "RecycleBin"},
    "Hayabusa": {"ts": ["Timestamp"], "event": ["RuleTitle"], "detail": ["Level", "EventID", "Details"], "source": "Hayabusa", "host": "Computer"},
    "Chainsaw": {"ts": ["timestamp", "system_time"], "event": ["detections", "name"], "detail": ["Event ID", "id", "path"], "source": "Chainsaw", "host": "computer"},
}


@_tool()
def csv_to_timeline(csv_path: str, preset: str | None = None, ts_column: str | None = None,
                    event_columns: list[str] | None = None, detail_columns: list[str] | None = None,
                    source: str | None = None, host: str | None = None, where: dict | None = None,
                    start: str | None = None, end: str | None = None, limit: int = 300) -> dict:
    """Convert a result CSV into orchestrator timeline rows
    [{"ts": ISO-8601 UTC, "source", "host", "event", "detail"}] — pass them to
    add_timeline_events. preset: PECmd | MFTECmd | EvtxECmd | AmcacheParser |
    AppCompatCacheParser | LECmd | JLECmd | RBCmd | Hayabusa | Chainsaw (or give columns).
    start/end (ISO) narrow the window; where = {"column": "regex"} filters rows.
    Timestamps without a zone are assumed UTC (EZ tools and Hayabusa default to UTC)."""
    pr = TIMELINE_PRESETS.get(preset or "", {})
    p = Path(csv_path).resolve()
    if not _is_within(p, OUT_ROOT):
        raise PermissionError("csv_to_timeline reads only result files under the output root")
    ts_cols = [ts_column] if ts_column else pr.get("ts", [])
    ev_cols = event_columns or pr.get("event", [])
    dt_cols = detail_columns or pr.get("detail", [])
    host_col = pr.get("host")
    if not ts_cols or not ev_cols:
        raise ValueError("need a preset or ts_column + event_columns")
    pats = {k: re.compile(v, re.I) for k, v in (where or {}).items()}
    lo, hi = _parse_ts(start) if start else None, _parse_ts(end) if end else None
    rows, skipped = [], 0
    with open(p, newline="", encoding="utf-8-sig", errors="replace") as f:
        for row in csv.DictReader(f):
            if pats and not all(k in row and pats[k].search(row[k] or "") for k in pats):
                continue
            ts = next((_parse_ts(row.get(c)) for c in ts_cols if row.get(c)), None)
            if ts is None:
                skipped += 1
                continue
            if (lo and ts < lo) or (hi and ts > hi):
                continue
            rows.append({
                "ts": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": source or pr.get("source", p.stem),
                "host": host or (row.get(host_col) if host_col else None) or "",
                "event": " · ".join(str(row[c]) for c in ev_cols if row.get(c)),
                "detail": " · ".join(f"{c}={row[c]}" for c in dt_cols if row.get(c)),
            })
    rows.sort(key=lambda r: r["ts"])
    out_file = p.with_name(p.stem + "_timeline.json")
    out_file.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"count": len(rows), "skipped_no_timestamp": skipped, "saved": str(out_file),
            "events": rows[:limit]}


def _parse_ts(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    s = re.sub(r"\s+([+-]\d{2}:?\d{2})$", r"\1", s)  # "… 09:41:11.000 +09:00" (Hayabusa)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # trim 7-digit fractions (.NET)
    for fmt in (None, "%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S.%f",
                "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            d = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s, fmt)
        except ValueError:
            continue
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    return None


# =============================================================================== main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--transport", default="stdio", choices=["stdio", "streamable-http", "sse"])
    ap.add_argument("--host", default="127.0.0.1", help="bind address (use the VM host-only IP)")
    ap.add_argument("--port", type=int, default=8091)
    a = ap.parse_args()
    if os.name != "nt" and not os.environ.get("DFIR_FORENSICS_ALLOW_NONWINDOWS"):
        sys.exit("win-forensics-mcp is Windows-only (run it inside the analysis VM)")
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    if a.transport == "stdio":
        mcp.run()
        return
    allowed = [f"{a.host}:{a.port}", a.host, "127.0.0.1", "localhost", f"127.0.0.1:{a.port}", f"localhost:{a.port}"]
    try:
        from mcp.server.transport_security import TransportSecuritySettings
        sec = TransportSecuritySettings(allowed_hosts=allowed)
    except Exception:
        sec = None
    if _SDK == 2:
        kw = {"host": a.host, "port": a.port}
        if sec is not None:
            kw["transport_security"] = sec
        mcp.run(a.transport, **kw)
    else:  # 1.x: options live on settings
        mcp.settings.host, mcp.settings.port = a.host, a.port
        if sec is not None and hasattr(mcp.settings, "transport_security"):
            mcp.settings.transport_security = sec
        mcp.run(a.transport)


if __name__ == "__main__":
    main()
