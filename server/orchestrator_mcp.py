#!/usr/bin/env python3
"""
DFIR Orchestrator MCP server
============================

ARTEX-style shared state for a multi-agent DFIR team
(malware analysis + digital forensics + threat hunting).

  Planner  ──intent──▶  Workers (triage / malware-static / malware-dynamic /
                                  forensics / threat-hunter)
     ▲                         │ fact · finding · unknown · timeline · trace
     │                         ▼
     └──────── Judge (verdicts, prove_goal) ──▶ Reporter (case bundle → PDF)

Two graphs, linked by anchors (same idea as ARTEX's asset graph / exploration graph):
  * Entity graph   — WHAT the case is about: hosts, users, files, samples, processes,
                     registry keys, services, domains, IPs, URLs, mutexes, log sources …
  * Exploration graph — HOW FAR we got: goal → intent → fact / finding / hint / unknown

Role separation is enforced by which tools each sub-agent is allowed to see
(agents/*.md `tools:` lists). Only the Judge agent gets judge_finding / prove_goal.

Run:  python orchestrator_mcp.py            (stdio transport)
Env:  DFIR_ORCH_DB   path to SQLite file (default: ./.dfir/orchestrator.db)
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

try:  # mcp SDK 1.x
    from mcp.server.fastmcp import FastMCP
except ModuleNotFoundError:  # mcp SDK 2.x renamed FastMCP → MCPServer (same decorator API)
    from mcp.server.mcpserver import MCPServer as FastMCP

DB_PATH = Path(os.environ.get("DFIR_ORCH_DB", "./.dfir/orchestrator.db")).expanduser()

DOMAINS = ("triage", "malware", "forensics", "hunting", "intel", "report")
WORKER_ROLES = ("triage", "malware-static", "malware-dynamic", "forensics", "threat-hunter")
ENTITY_KINDS = (
    "host", "user", "account", "file", "sample", "process", "registry", "service",
    "scheduled_task", "domain", "ip", "url", "email", "mutex", "hash", "certificate",
    "log_source", "disk_image", "memory_image", "pcap", "network_flow", "other",
)
NODE_TYPES = ("fact", "finding", "hint", "unknown")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCE = ("low", "medium", "high")
VERDICTS = ("confirmed", "rejected", "needs_evidence")
# node↔node edges only; goal→intent (intents.goal_id), intent→node (nodes.intent_id) and
# goal proof (goals.proof) are columns.
EDGE_RELS = ("derived_from", "contradicts", "resolves", "relates")

# Case-level constraints (set at intake from the user's words, enforced where possible).
CONSTRAINT_KEYS = {
    "static_only": "bool — 샘플 실행 금지. malware-dynamic intent 를 서버가 거부한다.",
    "network": "str — 'fakenet_only'(기본): VM 어댑터 끊김 + FakeNet 으로만 응답, 호스트 저장 금지",
    "snapshot_managed_by_user": "bool — 사용자가 스냅샷을 관리함. 작업자는 새로 찍지 않고 기록만.",
    "ransomware_decoy_only": "bool — 랜섬웨어는 미끼 파일만 둔 폴더에서만 실행",
    "fresh_start": "bool — 이전 세션의 기억·결과를 재사용하지 않음 (기본 true)",
    "tool_paths": "dict — 예: {'ida': 'E:\\IDA Professional 9.1'}",
    "sample_paths": "list — VM 안의 분석 대상 경로",
}
DEFAULT_CONSTRAINTS = {"static_only": False, "network": "fakenet_only",
                       "snapshot_managed_by_user": False, "ransomware_decoy_only": True,
                       "fresh_start": True}

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, scope TEXT, case_type TEXT,
  tlp TEXT DEFAULT 'AMBER', status TEXT DEFAULT 'open', constraints TEXT DEFAULT '{}',
  created_at REAL, closed_at REAL);
CREATE TABLE IF NOT EXISTS goals(
  id INTEGER PRIMARY KEY, case_id INTEGER, text TEXT, domain TEXT,
  success_criteria TEXT, status TEXT DEFAULT 'open', proof TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS todos(
  id INTEGER PRIMARY KEY, case_id INTEGER, seq INTEGER, title TEXT, domain TEXT,
  worker_role TEXT, depends_on TEXT DEFAULT '[]', requires_fact TEXT,
  status TEXT DEFAULT 'pending', intent_id INTEGER, note TEXT, updated_at REAL);
CREATE TABLE IF NOT EXISTS intents(
  id INTEGER PRIMARY KEY, case_id INTEGER, goal_id INTEGER, todo_id INTEGER,
  worker_role TEXT, objective TEXT, inputs TEXT, entity_ids TEXT DEFAULT '[]',
  needs_approval INTEGER DEFAULT 0, status TEXT DEFAULT 'queued', claimed_by TEXT,
  summary TEXT, created_at REAL, started_at REAL, finished_at REAL);
CREATE TABLE IF NOT EXISTS entities(
  id INTEGER PRIMARY KEY, case_id INTEGER, kind TEXT, value TEXT, parent_id INTEGER,
  attrs TEXT DEFAULT '{}', first_seen_intent INTEGER, created_at REAL,
  UNIQUE(case_id, kind, value));
CREATE TABLE IF NOT EXISTS nodes(
  id INTEGER PRIMARY KEY, case_id INTEGER, type TEXT, intent_id INTEGER, domain TEXT,
  title TEXT, body TEXT, severity TEXT, confidence TEXT, attack_ids TEXT DEFAULT '[]',
  evidence TEXT DEFAULT '[]', status TEXT, created_by TEXT, created_at REAL, updated_at REAL);
CREATE TABLE IF NOT EXISTS edges(
  src INTEGER, dst INTEGER, rel TEXT, PRIMARY KEY(src, dst, rel));
CREATE TABLE IF NOT EXISTS anchors(
  node_id INTEGER, entity_id INTEGER, PRIMARY KEY(node_id, entity_id));
CREATE TABLE IF NOT EXISTS timeline(
  id INTEGER PRIMARY KEY, case_id INTEGER, ts TEXT, source TEXT, host TEXT,
  event TEXT, detail TEXT, entity_id INTEGER, node_id INTEGER, intent_id INTEGER,
  superseded INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS traces(
  id INTEGER PRIMARY KEY, case_id INTEGER, intent_id INTEGER, step INTEGER,
  tool TEXT, summary TEXT, output_excerpt TEXT, ts REAL);
CREATE VIRTUAL TABLE IF NOT EXISTS traces_fts USING fts5(
  summary, output_excerpt, tool, content='traces', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS traces_ai AFTER INSERT ON traces BEGIN
  INSERT INTO traces_fts(rowid, summary, output_excerpt, tool)
  VALUES (new.id, new.summary, new.output_excerpt, new.tool);
END;
CREATE TABLE IF NOT EXISTS judgments(
  id INTEGER PRIMARY KEY, finding_id INTEGER, verdict TEXT, rationale TEXT,
  required_evidence TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS artifacts(
  id INTEGER PRIMARY KEY, case_id INTEGER, kind TEXT, path TEXT, caption TEXT,
  intent_id INTEGER, node_id INTEGER, ts REAL);
CREATE TABLE IF NOT EXISTS env_changes(
  id INTEGER PRIMARY KEY, case_id INTEGER, change TEXT, restore TEXT, ts REAL);
"""

mcp = FastMCP(
    "dfir-orchestrator",
    instructions=(
        "Shared case state for a multi-agent DFIR team (malware analysis, digital forensics, "
        "threat hunting). Planner creates goals/todos/intents; workers claim one intent, record "
        "facts/findings/unknowns/timeline/traces and complete it; Judge verifies findings and "
        "proves goals; Reporter exports the case bundle and renders the PDF. Every finding must "
        "carry evidence (tool + output reference). Never mark your own finding confirmed."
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


# --------------------------------------------------------------------------- db helpers
def _now() -> float:
    return time.time()


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def _init() -> None:
    with db() as con:
        con.executescript(SCHEMA)
        # migrate databases created by v0.1.0
        for table, col, ddl in (("cases", "constraints", "TEXT DEFAULT '{}'"),
                                ("timeline", "superseded", "INTEGER DEFAULT 0")):
            cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
            if col not in cols:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def _rows(cur) -> list[dict]:
    out = []
    for r in cur.fetchall():
        d = dict(r)
        for k in ("depends_on", "entity_ids", "attrs", "attack_ids", "evidence", "inputs",
                  "required_evidence", "proof", "constraints"):
            if k in d and isinstance(d[k], str) and d[k][:1] in "[{":
                try:
                    d[k] = json.loads(d[k])
                except json.JSONDecodeError:
                    pass
        out.append(d)
    return out


def _one(con, sql, args=()) -> dict | None:
    r = _rows(con.execute(sql, args))
    return r[0] if r else None


def _check(value, allowed, name):
    if value not in allowed:
        raise ValueError(f"{name} must be one of {list(allowed)}, got {value!r}")


def _case_or_raise(con, case_id: int) -> dict:
    c = _one(con, "SELECT * FROM cases WHERE id=?", (case_id,))
    if not c:
        raise ValueError(f"case {case_id} not found")
    return c


def _refresh_todo_readiness(con, case_id: int) -> None:
    """pending → ready when every dependency is done (and requires_fact, if set, exists)."""
    todos = _rows(con.execute("SELECT * FROM todos WHERE case_id=?", (case_id,)))
    done = {t["id"] for t in todos if t["status"] == "done"}
    for t in todos:
        if t["status"] != "pending":
            continue
        deps = t["depends_on"] or []
        if not all(d in done for d in deps):
            continue
        if t["requires_fact"]:
            hit = con.execute(
                "SELECT 1 FROM nodes WHERE case_id=? AND type IN ('fact','finding') "
                "AND (title LIKE ? OR body LIKE ?) LIMIT 1",
                (case_id, f"%{t['requires_fact']}%", f"%{t['requires_fact']}%"),
            ).fetchone()
            if not hit:
                continue
        con.execute("UPDATE todos SET status='ready', updated_at=? WHERE id=?", (_now(), t["id"]))


def _upsert_entity(con, case_id, kind, value, parent_id=None, attrs=None, intent_id=None) -> int:
    _check(kind, ENTITY_KINDS, "kind")
    value = value.strip()
    row = con.execute(
        "SELECT id, attrs FROM entities WHERE case_id=? AND kind=? AND value=?",
        (case_id, kind, value),
    ).fetchone()
    if row:
        merged = json.loads(row["attrs"] or "{}")
        merged.update(attrs or {})
        con.execute(
            "UPDATE entities SET attrs=?, parent_id=COALESCE(?, parent_id) WHERE id=?",
            (json.dumps(merged, ensure_ascii=False), parent_id, row["id"]),
        )
        return row["id"]
    cur = con.execute(
        "INSERT INTO entities(case_id, kind, value, parent_id, attrs, first_seen_intent, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (case_id, kind, value, parent_id, json.dumps(attrs or {}, ensure_ascii=False), intent_id, _now()),
    )
    return cur.lastrowid


def _add_node(con, case_id, ntype, title, body, intent_id=None, domain=None, severity=None,
              confidence=None, attack_ids=None, evidence=None, entity_ids=None,
              derived_from=None, created_by=None, status=None) -> int:
    _check(ntype, NODE_TYPES, "type")
    if severity:
        _check(severity, SEVERITIES, "severity")
    if confidence:
        _check(confidence, CONFIDENCE, "confidence")
    if domain is None and intent_id:
        it = con.execute("SELECT worker_role FROM intents WHERE id=?", (intent_id,)).fetchone()
        if it:
            domain = _role_domain(it["worker_role"])
    cur = con.execute(
        "INSERT INTO nodes(case_id,type,intent_id,domain,title,body,severity,confidence,attack_ids,"
        "evidence,status,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (case_id, ntype, intent_id, domain, title, body, severity, confidence,
         json.dumps(attack_ids or []), json.dumps(evidence or [], ensure_ascii=False),
         status, created_by, _now(), _now()),
    )
    nid = cur.lastrowid
    for eid in entity_ids or []:
        con.execute("INSERT OR IGNORE INTO anchors VALUES (?,?)", (nid, eid))
    for src in derived_from or []:
        con.execute("INSERT OR IGNORE INTO edges VALUES (?,?,?)", (nid, src, "derived_from"))
    return nid


def _role_domain(role: str | None) -> str | None:
    return {
        "triage": "triage", "malware-static": "malware", "malware-dynamic": "malware",
        "forensics": "forensics", "threat-hunter": "hunting",
    }.get(role or "")


# =========================================================================== PLANNER
@_tool()
def create_case(title: str, scope: str, case_type: str = "malware",
                tlp: str = "AMBER", constraints: dict | None = None) -> dict:
    """[planner] Open a new case.
    case_type: malware | incident | hunt | mixed (drives the report skeleton).
    scope: what is in/out of scope (sample paths, hosts, time window, evidence sources).
    constraints: the user's hard conditions, merged over defaults —
      static_only (bool), network ('fakenet_only'), snapshot_managed_by_user (bool),
      ransomware_decoy_only (bool), fresh_start (bool), tool_paths (dict), sample_paths (list).
    Every worker receives these with claim_intent."""
    merged = {**DEFAULT_CONSTRAINTS, **(constraints or {})}
    unknown = set(merged) - set(CONSTRAINT_KEYS)
    if unknown:
        raise ValueError(f"unknown constraint keys {sorted(unknown)}; allowed: {CONSTRAINT_KEYS}")
    with db() as con:
        cur = con.execute(
            "INSERT INTO cases(title,scope,case_type,tlp,constraints,created_at) VALUES (?,?,?,?,?,?)",
            (title, scope, case_type, tlp, json.dumps(merged, ensure_ascii=False), _now()),
        )
        return {"case_id": cur.lastrowid, "constraints": merged}


@_tool()
def set_constraints(case_id: int, constraints: dict) -> dict:
    """[planner] Update case constraints mid-investigation (merge), e.g. the user says
    '정적 분석만, 실행하면 안돼' → {"static_only": true}. Queued malware-dynamic intents are
    cancelled when static_only becomes true."""
    unknown = set(constraints) - set(CONSTRAINT_KEYS)
    if unknown:
        raise ValueError(f"unknown constraint keys {sorted(unknown)}; allowed: {CONSTRAINT_KEYS}")
    with db() as con:
        c = _case_or_raise(con, case_id)
        merged = {**(c.get("constraints") or {}), **constraints}
        con.execute("UPDATE cases SET constraints=? WHERE id=?",
                    (json.dumps(merged, ensure_ascii=False), case_id))
        cancelled = []
        if merged.get("static_only"):
            for r in con.execute("SELECT id FROM intents WHERE case_id=? AND worker_role='malware-dynamic' "
                                 "AND status='queued'", (case_id,)).fetchall():
                con.execute("UPDATE intents SET status='failed', summary='cancelled: static_only' WHERE id=?",
                            (r["id"],))
                cancelled.append(r["id"])
        return {"constraints": merged, "cancelled_intents": cancelled}


@_tool()
def add_goal(case_id: int, text: str, domain: str, success_criteria: str) -> dict:
    """[planner] Add an investigation goal, e.g. 'Determine whether sample X is malicious',
    'Establish initial access vector on HOST-01', 'Hunt for the same TTP across the fleet'.
    success_criteria: what evidence would prove it (the Judge checks against this)."""
    _check(domain, DOMAINS, "domain")
    with db() as con:
        _case_or_raise(con, case_id)
        cur = con.execute(
            "INSERT INTO goals(case_id,text,domain,success_criteria,created_at) VALUES (?,?,?,?,?)",
            (case_id, text, domain, success_criteria, _now()),
        )
        return {"goal_id": cur.lastrowid}


@_tool()
def set_todolist(case_id: int, items: list[dict]) -> dict:
    """[planner] Record (or extend) the ordered, dependency-aware todolist ONCE; later wakes
    only update it. Each item: {"title", "worker_role", "depends_on": [seq...],
    "requires_fact": optional substring that must appear in a fact/finding first}.
    'seq' values in depends_on refer to positions (1-based) within THIS call's items list."""
    with db() as con:
        _case_or_raise(con, case_id)
        base = con.execute("SELECT COALESCE(MAX(seq),0) FROM todos WHERE case_id=?",
                           (case_id,)).fetchone()[0]
        ids: list[int] = []
        for i, it in enumerate(items, start=1):
            role = it.get("worker_role", "triage")
            _check(role, WORKER_ROLES, "worker_role")
            deps = [ids[d - 1] for d in it.get("depends_on", []) if 0 < d <= len(ids)]
            cur = con.execute(
                "INSERT INTO todos(case_id,seq,title,domain,worker_role,depends_on,requires_fact,"
                "updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (case_id, base + i, it["title"], _role_domain(role), role, json.dumps(deps),
                 it.get("requires_fact"), _now()),
            )
            ids.append(cur.lastrowid)
        _refresh_todo_readiness(con, case_id)
        return {"todo_ids": ids, "todos": _rows(con.execute(
            "SELECT id,seq,title,worker_role,depends_on,status FROM todos WHERE case_id=? ORDER BY seq",
            (case_id,)))}


@_tool()
def update_todo(todo_id: int, status: str, note: str = "") -> dict:
    """[planner] Mark a todo done / blocked / skipped (or back to pending)."""
    _check(status, ("pending", "ready", "in_progress", "done", "blocked", "skipped"), "status")
    with db() as con:
        t = _one(con, "SELECT * FROM todos WHERE id=?", (todo_id,))
        if not t:
            raise ValueError("todo not found")
        con.execute("UPDATE todos SET status=?, note=?, updated_at=? WHERE id=?",
                    (status, note, _now(), todo_id))
        _refresh_todo_readiness(con, t["case_id"])
        return {"ok": True}


@_tool()
def assign_intent(case_id: int, worker_role: str, objective: str, goal_id: int | None = None,
                  todo_id: int | None = None, inputs: dict | None = None,
                  entity_ids: list[int] | None = None, needs_approval: bool = False) -> dict:
    """[planner] Emit ONE intent for ONE worker. Only emit when the direction is new
    (check case_overview / list_intents first). inputs: paths, hashes, hosts, time windows,
    hypotheses. needs_approval=true for anything that executes a sample, runs scripts on a
    host, or touches the network — the worker must obtain human approval first."""
    _check(worker_role, WORKER_ROLES, "worker_role")
    with db() as con:
        c = _case_or_raise(con, case_id)
        cons = c.get("constraints") or {}
        if cons.get("static_only") and worker_role == "malware-dynamic":
            return {"error": "refused: case is static_only (사용자 지시: 샘플 실행 금지). "
                             "런타임 확인이 필요한 질문은 unknown 으로 남기고 보고서 '한계'로 보내세요."}
        dup = con.execute(
            "SELECT id FROM intents WHERE case_id=? AND worker_role=? AND objective=? "
            "AND status IN ('queued','claimed','done')", (case_id, worker_role, objective),
        ).fetchone()
        if dup:
            return {"intent_id": dup["id"], "duplicate": True}
        cur = con.execute(
            "INSERT INTO intents(case_id,goal_id,todo_id,worker_role,objective,inputs,entity_ids,"
            "needs_approval,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (case_id, goal_id, todo_id, worker_role, objective,
             json.dumps(inputs or {}, ensure_ascii=False), json.dumps(entity_ids or []),
             int(needs_approval), _now()),
        )
        iid = cur.lastrowid
        if todo_id:
            con.execute("UPDATE todos SET status='in_progress', intent_id=?, updated_at=? WHERE id=?",
                        (iid, _now(), todo_id))
        return {"intent_id": iid}


@_tool()
def list_intents(case_id: int, status: str | None = None) -> list[dict]:
    """[shared] List intents (optionally by status: queued / claimed / done / failed)."""
    with db() as con:
        sql = ("SELECT id,worker_role,objective,status,needs_approval,summary,goal_id,todo_id "
               "FROM intents WHERE case_id=?")
        args: list[Any] = [case_id]
        if status:
            sql += " AND status=?"
            args.append(status)
        return _rows(con.execute(sql + " ORDER BY id", args))


# =========================================================================== SHARED READ
@_tool()
def case_overview(case_id: int) -> dict:
    """[shared] One-call situation picture: case, goals, todolist, intent counts, finding
    status counts, open unknowns, entity counts by kind, latest judgments."""
    with db() as con:
        c = _case_or_raise(con, case_id)
        _refresh_todo_readiness(con, case_id)
        return {
            "case": c,
            "goals": _rows(con.execute("SELECT id,text,domain,success_criteria,status FROM goals WHERE case_id=?", (case_id,))),
            "todolist": _rows(con.execute("SELECT id,seq,title,worker_role,depends_on,status,intent_id,note FROM todos WHERE case_id=? ORDER BY seq", (case_id,))),
            "intents_by_status": dict(con.execute("SELECT status,COUNT(*) FROM intents WHERE case_id=? GROUP BY status", (case_id,)).fetchall()),
            "findings_by_status": dict(con.execute("SELECT status,COUNT(*) FROM nodes WHERE case_id=? AND type='finding' GROUP BY status", (case_id,)).fetchall()),
            "open_unknowns": _rows(con.execute("SELECT id,title,domain,intent_id FROM nodes WHERE case_id=? AND type='unknown' AND status='open'", (case_id,))),
            "hints": _rows(con.execute("SELECT id,title,body FROM nodes WHERE case_id=? AND type='hint' ORDER BY id DESC LIMIT 10", (case_id,))),
            "entities_by_kind": dict(con.execute("SELECT kind,COUNT(*) FROM entities WHERE case_id=? GROUP BY kind", (case_id,)).fetchall()),
            "recent_judgments": _rows(con.execute("SELECT j.finding_id,j.verdict,j.rationale,n.title FROM judgments j JOIN nodes n ON n.id=j.finding_id WHERE n.case_id=? ORDER BY j.id DESC LIMIT 10", (case_id,))),
        }


@_tool()
def query_nodes(case_id: int, type: str | None = None, domain: str | None = None,
                status: str | None = None, text: str | None = None, limit: int = 50) -> list[dict]:
    """[shared] Search facts / findings / hints / unknowns with their anchored entities."""
    with db() as con:
        sql, args = "SELECT * FROM nodes WHERE case_id=?", [case_id]
        for col, val in (("type", type), ("domain", domain), ("status", status)):
            if val:
                sql += f" AND {col}=?"
                args.append(val)
        if text:
            sql += " AND (title LIKE ? OR body LIKE ?)"
            args += [f"%{text}%", f"%{text}%"]
        nodes = _rows(con.execute(sql + " ORDER BY id DESC LIMIT ?", args + [limit]))
        for n in nodes:
            n["entities"] = _rows(con.execute(
                "SELECT e.id,e.kind,e.value FROM anchors a JOIN entities e ON e.id=a.entity_id WHERE a.node_id=?",
                (n["id"],)))
        return nodes


@_tool()
def query_entities(case_id: int, kind: str | None = None, text: str | None = None,
                   limit: int = 100) -> list[dict]:
    """[shared] Search the entity graph (hosts, files, processes, IOCs …)."""
    with db() as con:
        sql, args = "SELECT * FROM entities WHERE case_id=?", [case_id]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if text:
            sql += " AND (value LIKE ? OR attrs LIKE ?)"
            args += [f"%{text}%", f"%{text}%"]
        return _rows(con.execute(sql + " ORDER BY id LIMIT ?", args + [limit]))


@_tool()
def get_timeline(case_id: int, host: str | None = None, start: str | None = None,
                 end: str | None = None, limit: int = 500) -> list[dict]:
    """[shared] Unified forensic timeline (ISO-8601 UTC timestamps sort lexically)."""
    with db() as con:
        sql, args = "SELECT * FROM timeline WHERE case_id=? AND superseded=0", [case_id]
        if host:
            sql += " AND host=?"
            args.append(host)
        if start:
            sql += " AND ts>=?"
            args.append(start)
        if end:
            sql += " AND ts<=?"
            args.append(end)
        return _rows(con.execute(sql + " ORDER BY ts LIMIT ?", args + [limit]))


# =========================================================================== WORKER
@_tool()
def claim_intent(intent_id: int, worker_name: str) -> dict:
    """[worker] Claim the intent you were given. Returns the objective, inputs and the
    anchored source entities. If needs_approval is true you MUST get explicit human
    approval (and take a VM snapshot) before any execution step."""
    with db() as con:
        it = _one(con, "SELECT * FROM intents WHERE id=?", (intent_id,))
        if not it:
            raise ValueError("intent not found")
        if it["status"] not in ("queued", "claimed"):
            return {"error": f"intent already {it['status']}"}
        con.execute("UPDATE intents SET status='claimed', claimed_by=?, started_at=? WHERE id=?",
                    (worker_name, _now(), intent_id))
        it["entities"] = _rows(con.execute(
            f"SELECT id,kind,value,attrs FROM entities WHERE id IN ({','.join('?' * len(it['entity_ids']))})",
            it["entity_ids"])) if it["entity_ids"] else []
        it["goal"] = _one(con, "SELECT text,success_criteria FROM goals WHERE id=?", (it["goal_id"],)) if it["goal_id"] else None
        case = _one(con, "SELECT constraints FROM cases WHERE id=?", (it["case_id"],)) or {}
        it["case_constraints"] = case.get("constraints") or {}
        prev = _rows(con.execute(
            "SELECT id,objective,summary FROM intents WHERE case_id=? AND worker_role=? AND status='superseded'",
            (it["case_id"], it["worker_role"])))
        if prev:
            it["previous_attempts"] = prev  # 재분석: 이전 시도에서 막힌 지점을 넘어서야 한다
        return it


@_tool()
def upsert_entity(case_id: int, kind: str, value: str, parent_id: int | None = None,
                  attrs: dict | None = None, intent_id: int | None = None) -> dict:
    """[worker] Add/merge an entity (dedup on kind+value). Use parent_id for containment:
    host→process, sample→dropped file, domain→url. attrs: hashes, sizes, paths, first/last seen."""
    with db() as con:
        _case_or_raise(con, case_id)
        return {"entity_id": _upsert_entity(con, case_id, kind, value, parent_id, attrs, intent_id)}


@_tool()
def record_fact(case_id: int, intent_id: int, title: str, body: str,
                evidence: list[dict], entity_ids: list[int] | None = None,
                derived_from: list[int] | None = None) -> dict:
    """[worker] Record an observed fact (no interpretation). evidence: list of
    {"tool": "...", "ref": "output file / trace id / address", "excerpt": "short"}."""
    if not evidence:
        raise ValueError("a fact needs at least one evidence item")
    with db() as con:
        return {"node_id": _add_node(con, case_id, "fact", title, body, intent_id,
                                     evidence=evidence, entity_ids=entity_ids,
                                     derived_from=derived_from, status="observed")}


@_tool()
def submit_finding(case_id: int, intent_id: int, title: str, body: str, severity: str,
                   confidence: str, evidence: list[dict], attack_ids: list[str] | None = None,
                   entity_ids: list[int] | None = None, derived_from: list[int] | None = None,
                   worker_name: str = "") -> dict:
    """[worker] Submit an interpreted finding (e.g. 'C2 config decrypted with RC4 key X',
    'Initial access via phishing LNK at 2026-10-20T01:12Z'). Always lands as 'pending' —
    only the Judge can confirm it. Link the facts it rests on via derived_from."""
    if not evidence:
        raise ValueError("a finding needs evidence")
    with db() as con:
        nid = _add_node(con, case_id, "finding", title, body, intent_id, severity=severity,
                        confidence=confidence, attack_ids=attack_ids, evidence=evidence,
                        entity_ids=entity_ids, derived_from=derived_from,
                        created_by=worker_name, status="pending")
        return {"node_id": nid, "status": "pending"}


@_tool()
def record_hint(case_id: int, title: str, body: str, intent_id: int | None = None) -> dict:
    """[worker/main] A lead worth following that is not yet a fact (also used for human hints)."""
    with db() as con:
        return {"node_id": _add_node(con, case_id, "hint", title, body, intent_id, status="open")}


@_tool()
def record_unknown(case_id: int, intent_id: int, question: str, why_it_matters: str,
                   suggested_role: str | None = None) -> dict:
    """[worker] Log an open question another role should answer, e.g. static worker:
    'Is the 0x3A6A93 command reachable at runtime?' → suggested_role malware-dynamic."""
    with db() as con:
        body = why_it_matters + (f"\n[suggested_role] {suggested_role}" if suggested_role else "")
        return {"node_id": _add_node(con, case_id, "unknown", question, body, intent_id, status="open")}


@_tool()
def resolve_unknown(unknown_id: int, resolution: str, by_node_id: int | None = None) -> dict:
    """[worker] Close an unknown, pointing at the fact/finding that answers it."""
    with db() as con:
        con.execute("UPDATE nodes SET status='resolved', body=body||?, updated_at=? WHERE id=? AND type='unknown'",
                    (f"\n[resolution] {resolution}", _now(), unknown_id))
        if by_node_id:
            con.execute("INSERT OR IGNORE INTO edges VALUES (?,?,?)", (by_node_id, unknown_id, "resolves"))
        return {"ok": True}


@_tool()
def add_timeline_events(case_id: int, events: list[dict], intent_id: int | None = None) -> dict:
    """[worker] Bulk-add timeline rows. Each: {"ts": ISO-8601 UTC, "source": "Sysmon 1 /
    $MFT / Prefetch / EVTX 4624 / pcap / procmon …", "host", "event", "detail",
    optional "entity_id", "node_id"}."""
    with db() as con:
        for e in events:
            con.execute(
                "INSERT INTO timeline(case_id,ts,source,host,event,detail,entity_id,node_id,intent_id)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (case_id, e["ts"], e.get("source"), e.get("host"), e["event"], e.get("detail"),
                 e.get("entity_id"), e.get("node_id"), intent_id),
            )
        return {"added": len(events)}


@_tool()
def log_trace(case_id: int, intent_id: int, tool: str, summary: str,
              output_excerpt: str = "") -> dict:
    """[worker] Log one execution step (tool call + what it showed). Other workers can search
    these traces, so record useful raw observations even if they are not facts yet.
    Keep output_excerpt under ~4 KB."""
    with db() as con:
        step = con.execute("SELECT COALESCE(MAX(step),0)+1 FROM traces WHERE intent_id=?",
                           (intent_id,)).fetchone()[0]
        cur = con.execute(
            "INSERT INTO traces(case_id,intent_id,step,tool,summary,output_excerpt,ts) VALUES (?,?,?,?,?,?,?)",
            (case_id, intent_id, step, tool, summary, output_excerpt[:4096], _now()),
        )
        return {"trace_id": cur.lastrowid, "step": step}


@_tool()
def search_worker_traces(case_id: int, query: str, exclude_intent_id: int | None = None,
                         limit: int = 20) -> list[dict]:
    """[worker] Full-text search over other workers' execution steps (FTS5 syntax)."""
    with db() as con:
        sql = ("SELECT t.id,t.intent_id,t.step,t.tool,t.summary,substr(t.output_excerpt,1,400) AS excerpt "
               "FROM traces_fts f JOIN traces t ON t.id=f.rowid WHERE traces_fts MATCH ? AND t.case_id=?")
        args: list[Any] = [query, case_id]
        if exclude_intent_id:
            sql += " AND t.intent_id<>?"
            args.append(exclude_intent_id)
        return _rows(con.execute(sql + " ORDER BY rank LIMIT ?", args + [limit]))


@_tool()
def get_worker_trace(intent_id: int, steps: list[int] | None = None) -> list[dict]:
    """[worker] Pull full trace steps of a given intent."""
    with db() as con:
        sql, args = "SELECT * FROM traces WHERE intent_id=?", [intent_id]
        if steps:
            sql += f" AND step IN ({','.join('?' * len(steps))})"
            args += steps
        return _rows(con.execute(sql + " ORDER BY step", args))


@_tool()
def register_artifact(case_id: int, kind: str, path: str, caption: str,
                      intent_id: int | None = None, node_id: int | None = None) -> dict:
    """[worker] Register a file for the report: kind = screenshot | diagram | pcap | csv |
    yara | sigma | script | dump | other. Screenshots/diagrams become report figures
    (caption is used verbatim as the [그림 N] caption)."""
    with db() as con:
        cur = con.execute(
            "INSERT INTO artifacts(case_id,kind,path,caption,intent_id,node_id,ts) VALUES (?,?,?,?,?,?,?)",
            (case_id, kind, path, caption, intent_id, node_id, _now()),
        )
        return {"artifact_id": cur.lastrowid}


@_tool()
def log_env_change(case_id: int, change: str, restore: str) -> dict:
    """[worker] Record any change made to the analysis environment and how it was restored
    (becomes 부록 '분석 환경 변경과 복원')."""
    with db() as con:
        con.execute("INSERT INTO env_changes(case_id,change,restore,ts) VALUES (?,?,?,?)",
                    (case_id, change, restore, _now()))
        return {"ok": True}


@_tool()
def complete_intent(intent_id: int, summary: str, status: str = "done") -> dict:
    """[worker] Finish your intent (done | failed) with a 1–3 sentence summary, then STOP."""
    _check(status, ("done", "failed"), "status")
    with db() as con:
        it = _one(con, "SELECT * FROM intents WHERE id=?", (intent_id,))
        if not it:
            raise ValueError("intent not found")
        con.execute("UPDATE intents SET status=?, summary=?, finished_at=? WHERE id=?",
                    (status, summary, _now(), intent_id))
        if it["todo_id"] and status == "done":
            con.execute("UPDATE todos SET status='done', updated_at=? WHERE id=?", (_now(), it["todo_id"]))
        elif it["todo_id"]:
            con.execute("UPDATE todos SET status='blocked', note=?, updated_at=? WHERE id=?",
                        (summary, _now(), it["todo_id"]))
        _refresh_todo_readiness(con, it["case_id"])
        return {"ok": True}


@_tool()
def supersede_intent_results(intent_id: int, reason: str) -> dict:
    """[planner] 재분석: an earlier attempt (typically malware-dynamic before anti-analysis
    bypass) is replaced. Its facts, findings, unknowns and timeline rows are marked
    'superseded' (kept for history, excluded from reports); the intent becomes 'superseded'
    and its todo goes back to 'ready'. Then assign a fresh intent — the worker will see the
    previous attempt's summary in claim_intent.previous_attempts."""
    with db() as con:
        it = _one(con, "SELECT * FROM intents WHERE id=?", (intent_id,))
        if not it:
            raise ValueError("intent not found")
        n = con.execute("UPDATE nodes SET status='superseded', updated_at=? WHERE intent_id=? AND type<>'hint'",
                        (_now(), intent_id)).rowcount
        t = con.execute("UPDATE timeline SET superseded=1 WHERE intent_id=?", (intent_id,)).rowcount
        con.execute("UPDATE intents SET status='superseded', summary=COALESCE(summary,'')||? WHERE id=?",
                    (f" [superseded: {reason}]", intent_id))
        if it["todo_id"]:
            con.execute("UPDATE todos SET status='ready', intent_id=NULL, note=?, updated_at=? WHERE id=?",
                        (f"재분석: {reason}", _now(), it["todo_id"]))
        return {"ok": True, "nodes_superseded": n, "timeline_rows_superseded": t}


# =========================================================================== JUDGE
@_tool()
def list_pending_findings(case_id: int) -> list[dict]:
    """[judge] Findings awaiting a verdict (pending or needs_evidence), with evidence,
    anchored entities and the facts they derive from."""
    with db() as con:
        rows = _rows(con.execute(
            "SELECT * FROM nodes WHERE case_id=? AND type='finding' AND status IN ('pending','needs_evidence') ORDER BY id",
            (case_id,)))
        for n in rows:
            n["derived_from"] = _rows(con.execute(
                "SELECT n.id,n.type,n.title,n.evidence FROM edges e JOIN nodes n ON n.id=e.dst "
                "WHERE e.src=? AND e.rel='derived_from'", (n["id"],)))
            n["entities"] = _rows(con.execute(
                "SELECT e.kind,e.value FROM anchors a JOIN entities e ON e.id=a.entity_id WHERE a.node_id=?",
                (n["id"],)))
            n["judgment_history"] = _rows(con.execute(
                "SELECT verdict,rationale,required_evidence FROM judgments WHERE finding_id=? ORDER BY id",
                (n["id"],)))
        return rows


@_tool()
def judge_finding(finding_id: int, verdict: str, rationale: str,
                  required_evidence: list[str] | None = None,
                  adjusted_severity: str | None = None,
                  adjusted_confidence: str | None = None) -> dict:
    """[judge] Verdict on one finding: confirmed | rejected | needs_evidence.
    needs_evidence MUST list what is missing (each item becomes an unknown the Planner can
    route, e.g. 'dynamic confirmation of C2 beacon interval')."""
    _check(verdict, VERDICTS, "verdict")
    with db() as con:
        f = _one(con, "SELECT * FROM nodes WHERE id=? AND type='finding'", (finding_id,))
        if not f:
            raise ValueError("finding not found")
        if verdict == "needs_evidence" and not required_evidence:
            raise ValueError("needs_evidence requires required_evidence")
        con.execute("INSERT INTO judgments(finding_id,verdict,rationale,required_evidence,ts) VALUES (?,?,?,?,?)",
                    (finding_id, verdict, rationale, json.dumps(required_evidence or [], ensure_ascii=False), _now()))
        con.execute(
            "UPDATE nodes SET status=?, severity=COALESCE(?,severity), confidence=COALESCE(?,confidence), updated_at=? WHERE id=?",
            (verdict, adjusted_severity, adjusted_confidence, _now(), finding_id))
        created = []
        for req in required_evidence or []:
            created.append(_add_node(con, f["case_id"], "unknown", req,
                                     f"[judge] needed to confirm finding #{finding_id}: {f['title']}",
                                     domain=f["domain"], status="open", created_by="judge"))
            con.execute("INSERT OR IGNORE INTO edges VALUES (?,?,?)", (created[-1], finding_id, "relates"))
        return {"ok": True, "unknowns_created": created}


@_tool()
def prove_goal(goal_id: int, finding_ids: list[int], conclusion: str) -> dict:
    """[judge] Close a goal. Every cited finding must already be 'confirmed'."""
    with db() as con:
        g = _one(con, "SELECT * FROM goals WHERE id=?", (goal_id,))
        if not g:
            raise ValueError("goal not found")
        bad = [r["id"] for r in con.execute(
            f"SELECT id,status FROM nodes WHERE id IN ({','.join('?' * len(finding_ids))})", finding_ids)
            if r["status"] != "confirmed"] if finding_ids else ["(none cited)"]
        if bad:
            return {"ok": False, "error": f"findings not confirmed: {bad}"}
        con.execute("UPDATE goals SET status='proven', proof=? WHERE id=?",
                    (json.dumps({"findings": finding_ids, "conclusion": conclusion}, ensure_ascii=False), goal_id))
        return {"ok": True}


@_tool()
def set_goal_status(goal_id: int, status: str, reason: str) -> dict:
    """[judge] Mark a goal 'unprovable' or 'abandoned' (with reason) — e.g. stage-2 not obtained."""
    _check(status, ("open", "unprovable", "abandoned"), "status")
    with db() as con:
        con.execute("UPDATE goals SET status=?, proof=? WHERE id=?",
                    (status, json.dumps({"reason": reason}, ensure_ascii=False), goal_id))
        return {"ok": True}


# =========================================================================== REPORTER
@_tool()
def export_case_bundle(case_id: int, out_path: str) -> dict:
    """[reporter] Dump the whole case (goals, todos, intents, entities, nodes with
    verdicts, edges, timeline, artifacts, env changes) to a JSON file for report building.
    Rejected findings are included but flagged so the report can omit or footnote them."""
    with db() as con:
        c = _case_or_raise(con, case_id)
        bundle = {
            "case": c,
            "goals": _rows(con.execute("SELECT * FROM goals WHERE case_id=?", (case_id,))),
            "todos": _rows(con.execute("SELECT * FROM todos WHERE case_id=? ORDER BY seq", (case_id,))),
            "intents": _rows(con.execute("SELECT * FROM intents WHERE case_id=? AND status<>'superseded' ORDER BY id", (case_id,))),
            "entities": _rows(con.execute("SELECT * FROM entities WHERE case_id=? ORDER BY kind,id", (case_id,))),
            "nodes": _rows(con.execute("SELECT * FROM nodes WHERE case_id=? AND status IS NOT 'superseded' ORDER BY id", (case_id,))),
            "anchors": _rows(con.execute("SELECT a.* FROM anchors a JOIN nodes n ON n.id=a.node_id WHERE n.case_id=?", (case_id,))),
            "edges": _rows(con.execute("SELECT e.* FROM edges e JOIN nodes n ON n.id=e.src WHERE n.case_id=?", (case_id,))),
            "judgments": _rows(con.execute("SELECT j.* FROM judgments j JOIN nodes n ON n.id=j.finding_id WHERE n.case_id=? ORDER BY j.id", (case_id,))),
            "timeline": _rows(con.execute("SELECT * FROM timeline WHERE case_id=? AND superseded=0 ORDER BY ts", (case_id,))),
            "superseded_intents": _rows(con.execute("SELECT id,worker_role,objective,summary FROM intents WHERE case_id=? AND status='superseded' ORDER BY id", (case_id,))),
            "artifacts": _rows(con.execute("SELECT * FROM artifacts WHERE case_id=? ORDER BY id", (case_id,))),
            "env_changes": _rows(con.execute("SELECT * FROM env_changes WHERE case_id=? ORDER BY id", (case_id,))),
        }
        bundle["stats"] = {
            "findings_confirmed": sum(1 for n in bundle["nodes"] if n["type"] == "finding" and n["status"] == "confirmed"),
            "findings_rejected": sum(1 for n in bundle["nodes"] if n["type"] == "finding" and n["status"] == "rejected"),
            "findings_unverified": sum(1 for n in bundle["nodes"] if n["type"] == "finding" and n["status"] in ("pending", "needs_evidence")),
            "open_unknowns": sum(1 for n in bundle["nodes"] if n["type"] == "unknown" and n["status"] == "open"),
        }
    p = Path(out_path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(bundle, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return {"path": str(p), "stats": bundle["stats"]}


@_tool()
def close_case(case_id: int) -> dict:
    """[planner] Close the case after the report is delivered."""
    with db() as con:
        con.execute("UPDATE cases SET status='closed', closed_at=? WHERE id=?", (_now(), case_id))
        return {"ok": True}


_init()

if __name__ == "__main__":
    mcp.run()
