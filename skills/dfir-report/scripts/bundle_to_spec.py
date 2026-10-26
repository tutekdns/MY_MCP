#!/usr/bin/env python3
"""
bundle_to_spec.py — turn an orchestrator case bundle (export_case_bundle) into a DRAFT
report spec for build_report.py.

Everything that can be derived from data is filled in (cover table, findings, evidence,
timeline, ATT&CK, IOC, Judge verdicts, unknowns, environment changes, figures).
Narrative the Reporter must write is marked with a [TODO] callout; build_report.py
refuses to render while any [TODO] remains (unless --allow-todo).

Usage:
  python bundle_to_spec.py bundle.json -o report.json [--template report|guide]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path

DOC_KIND = {
    "malware": ("악성코드 정밀 분석 보고서", "MALWARE ANALYSIS REPORT", "악성코드 분석 보고서"),
    "incident": ("침해사고 디지털 포렌식 분석 보고서", "DIGITAL FORENSICS & INCIDENT RESPONSE REPORT", "침해사고 분석 보고서"),
    "hunt": ("위협 헌팅 결과 보고서", "THREAT HUNTING REPORT", "위협 헌팅 보고서"),
    "mixed": ("침해사고 종합 분석 보고서", "DFIR · MALWARE · THREAT HUNTING REPORT", "종합 분석 보고서"),
}
SEV_KO = {"critical": "긴급", "high": "높음", "medium": "중간", "low": "낮음", "info": "정보"}
CONF_KO = {"high": "높음", "medium": "중간", "low": "낮음"}
VERDICT_KO = {"confirmed": "확정", "rejected": "기각", "needs_evidence": "증거 보강 필요", "pending": "미판정"}
ROLE_KO = {"triage": "트리아지", "malware-static": "정적 분석", "malware-dynamic": "동적 분석",
           "forensics": "디지털 포렌식", "threat-hunter": "위협 헌팅"}
IOC_KINDS = ("hash", "sample", "file", "domain", "ip", "url", "email", "mutex", "registry",
             "service", "scheduled_task", "certificate")
IOC_KO = {"hash": "해시", "sample": "샘플", "file": "파일/경로", "domain": "도메인", "ip": "IP",
          "url": "URL", "email": "이메일", "mutex": "뮤텍스", "registry": "레지스트리",
          "service": "서비스", "scheduled_task": "예약 작업", "certificate": "인증서"}
SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _superseded_line(i: dict) -> str:
    summary = i.get("summary") or ""
    m = re.search(r"\s*\[superseded: (.*?)\]\s*$", summary)
    reason = m.group(1) if m else ""
    prev = summary[:m.start()] if m else summary
    role = ROLE_KO.get(i["worker_role"], i["worker_role"])
    out = f"이전 시도(작업 #{i['id']}, {role}) 결과는 재분석으로 대체되었다."
    if prev:
        out += f" 이전 결과: {prev}."
    if reason:
        out += f" 사유: {reason}."
    return out


def todo(what: str) -> dict:
    return {"type": "callout", "kind": "warn", "label": "[TODO]", "title": what,
            "lines": ["Reporter가 서술을 채운 뒤 이 블록을 삭제하세요."]}


def defang(kind: str, v: str) -> str:
    if kind in ("domain", "url"):
        v = v.replace("http://", "hxxp://").replace("https://", "hxxps://")
        parts = v.rsplit(".", 1)
        return "[.]".join(parts) if len(parts) == 2 and "[.]" not in v else v
    if kind == "ip":
        return v.replace(".", "[.]", 3) if v.count(".") == 3 and "[.]" not in v else v
    return v


def evidence_rows(ev: list) -> list[list[str]]:
    rows = []
    for e in ev or []:
        if isinstance(e, dict):
            rows.append([e.get("tool", ""), e.get("ref", ""), e.get("excerpt", "")])
        else:
            rows.append(["", str(e), ""])
    return rows


def build(bundle: dict, template: str) -> dict:
    case = bundle["case"]
    ctype = case.get("case_type") or "malware"
    cons = case.get("constraints") or {}
    static_only = bool(cons.get("static_only"))
    superseded = bundle.get("superseded_intents", [])
    title, kicker, short_kind = DOC_KIND.get(ctype, DOC_KIND["mixed"])
    ents = bundle.get("entities", [])
    by_id = {e["id"]: e for e in ents}
    nodes = bundle.get("nodes", [])
    intents = {i["id"]: i for i in bundle.get("intents", [])}
    findings = [n for n in nodes if n["type"] == "finding"]
    confirmed = [n for n in findings if n["status"] == "confirmed"]
    unverified = [n for n in findings if n["status"] in ("pending", "needs_evidence")]
    rejected = [n for n in findings if n["status"] == "rejected"]
    unknowns = [n for n in nodes if n["type"] == "unknown" and n["status"] == "open"]
    anchors = defaultdict(list)
    for a in bundle.get("anchors", []):
        if a["entity_id"] in by_id:
            anchors[a["node_id"]].append(by_id[a["entity_id"]])
    figs = defaultdict(list)
    loose_figs = []
    for art in bundle.get("artifacts", []):
        if art["kind"] in ("screenshot", "diagram"):
            (figs[art["node_id"]] if art.get("node_id") else loose_figs).append(art)

    samples = [e for e in ents if e["kind"] == "sample"]
    hosts = [e for e in ents if e["kind"] in ("host", "disk_image", "memory_image")]
    primary = samples[0] if samples else (hosts[0] if hosts else None)
    attrs = (primary or {}).get("attrs", {}) or {}
    md5 = attrs.get("md5")
    max_sev = max((SEV_ORDER.index(n["severity"]) for n in confirmed if n.get("severity")), default=None)
    date = dt.datetime.fromtimestamp(case.get("created_at") or 0).strftime("%Y-%m-%d") if case.get("created_at") else ""

    meta = {
        "kicker": kicker,
        "title": title,
        "subtitle": case["title"],
        "tagline": ["[TODO] 한 줄 요약 (위장 수법 · 핵심 기법 · 결과)",
                    " · ".join(sorted({ROLE_KO.get(i["worker_role"], i["worker_role"]) for i in intents.values()})) + " 종합 분석"],
        "pdf_title": f"{case['title']} {short_kind}",
        "header_left": f"{short_kind} · {case['title']}",
        "header_right": f"TLP:{case.get('tlp', 'AMBER')} · 내부 배포용",
        "footer_left": f"MD5 {md5}" if md5 else f"CASE-{case['id']:04d}",
        "disclaimer": "본 문서는 격리된 분석 환경에서 수행한 분석 결과이며, 지표(IOC)는 탐지·대응 목적에 한해 사용해야 합니다.",
        "cover_table": [
            ["분석 대상", (attrs.get("path") or (primary or {}).get("value", "")) if primary else "[TODO]"],
            *([["SHA-256", attrs["sha256"]]] if attrs.get("sha256") else []),
            ["분류", "[TODO] 예: 드로퍼 / 백도어 / 랜섬웨어 / 침해 호스트"],
            ["위험도", SEV_KO[SEV_ORDER[max_sev]] if max_sev is not None else "[TODO]"],
            ["분석 범위", case.get("scope", "") + (" — 정적 분석만 (샘플 실행 금지)" if static_only else "")],
            ["판정 현황", f"확정 {len(confirmed)} · 보강 필요/미판정 {len(unverified)} · 기각 {len(rejected)} · 미해결 질문 {len(unknowns)}"],
            ["분석 일자 / 환경", f"{date} / [TODO] FlareVM (Windows 10 x64) 등"],
        ],
    }
    if template == "guide":
        meta.update(kicker="BEGINNER HANDS-ON GUIDE", title="악성코드 분석 초보자 실습 가이드",
                    header_right="교육·방어 목적 전용",
                    footer_left=f"함께 보는 문서: {case['title']} 분석보고서.pdf",
                    cover_table_header=["항목", "내용"],
                    cover_table=[["대상 독자", "[TODO]"], ["실습 대상", meta["cover_table"][0][1]],
                                 ["목표", "[TODO]"], ["예상 소요 시간", "[TODO]"], ["필요 도구", "[TODO]"]],
                    cover_notice={"kind": "warn", "title": "가장 중요한 규칙 3가지",
                                  "lines": ["1. 실행 실험은 **스냅샷을 찍은 VM**에서만 합니다.",
                                            "2. 공유 폴더·클립보드 공유를 끄고 네트워크는 FakeNet 으로 격리합니다.",
                                            "3. [TODO] 이번 샘플에 특화된 주의사항"]},
                    number_start=0)

    def finding_blocks(ns: list[dict]) -> list[dict]:
        out = []
        for n in ns:
            out.append({"type": "h2", "text": n["title"]})
            out.append({"type": "p", "text": n.get("body") or ""})
            for art in figs.get(n["id"], []):
                out.append({"type": "image", "path": art["path"], "caption": art["caption"]})
            rows = evidence_rows(n.get("evidence"))
            ent = ", ".join(f"{e['kind']}:{e['value']}" for e in anchors.get(n["id"], []))
            meta_rows = [["심각도 / 신뢰도", f"{SEV_KO.get(n.get('severity'), '-')} / {CONF_KO.get(n.get('confidence'), '-')}"],
                         ["판정", VERDICT_KO.get(n["status"], n["status"])]]
            if n.get("attack_ids"):
                meta_rows.append(["ATT&CK", ", ".join(n["attack_ids"])])
            if ent:
                meta_rows.append(["관련 엔티티", ent])
            out.append({"type": "table", "header": ["항목", "값"], "rows": meta_rows, "widths": [0.2, 0.8]})
            out.append({"type": "spacer", "height": 6})
            if rows:
                out.append({"type": "table", "header": ["도구", "근거 위치", "발췌"], "rows": rows,
                            "widths": [0.18, 0.37, 0.45], "mono_cols": [1, 2],
                            "caption": f"{n['title']} — 근거"})
        return out or [{"type": "p", "text": "해당 영역에서 확정된 결과가 없다."}]

    def by_role(*roles):
        return [n for n in confirmed if intents.get(n.get("intent_id"), {}).get("worker_role") in roles]

    def facts_table(*roles) -> list[dict]:
        fs = [n for n in nodes if n["type"] == "fact"
              and intents.get(n.get("intent_id"), {}).get("worker_role") in roles]
        if not fs:
            return []
        rows = []
        for n in fs:
            ev = n.get("evidence") or []
            tool = ", ".join(sorted({e.get("tool", "") for e in ev if isinstance(e, dict)}))
            ref = "; ".join(e.get("ref", "") for e in ev if isinstance(e, dict))
            rows.append([n["title"], n.get("body") or "", tool, ref])
        return [{"type": "h2", "text": "관찰 사실"},
                {"type": "table", "header": ["관찰", "내용", "도구", "근거 위치"],
                 "widths": [0.3, 0.32, 0.16, 0.22], "mono_cols": [3], "rows": rows,
                 "caption": "작업 에이전트가 기록한 관찰 사실 (해석 없음)"}]

    def section(roles: tuple, extra_before: list | None = None) -> list[dict]:
        found = by_role(*roles)
        blocks = list(extra_before or [])
        blocks += facts_table(*roles)
        if found:
            blocks += finding_blocks(found)
        elif not blocks:
            blocks = [{"type": "p", "text": "해당 영역에서 확정된 결과가 없다."}]
        return blocks

    # ---- chapters
    ch: list[dict] = []
    overview = [todo("Overview 서술 (전체 흐름을 한 장으로 요약)")]
    overview.append({"type": "overview", "title": f"Operations Flow — {case['title']}",
                     "nodes": [], "edges": [], "steps": [],
                     "caption": "[TODO] Overview — 동작 흐름 요약"})
    ch.append({"title": "Overview — 흐름 한눈에 보기", "short": "Overview", "blocks": overview})

    summary = [todo("Executive Summary 3~5 문단 (무엇을, 어떻게, 결과, 배후, 대응)"),
               {"type": "h3", "text": "핵심 결론"},
               {"type": "table", "header": ["구분", "결론"], "widths": [0.17, 0.83],
                "rows": [["유형", "[TODO]"], ["핵심 기법", "[TODO]"], ["배후", "[TODO]"], ["탐지", "[TODO]"]],
                "caption": "분석 결과 핵심 요약"}]
    if confirmed:
        summary.append({"type": "table", "header": ["#", "확정 결과", "심각도", "신뢰도"],
                        "widths": [0.06, 0.66, 0.14, 0.14],
                        "rows": [[str(i), n["title"], SEV_KO.get(n.get("severity"), "-"), CONF_KO.get(n.get("confidence"), "-")]
                                 for i, n in enumerate(confirmed, 1)],
                        "caption": "Judge 가 확정한 결과 목록"})
    ch.append({"title": "요약 (Executive Summary)", "short": "요약", "blocks": summary})

    goals = bundle.get("goals", [])
    overview_blocks = [
        {"type": "h2", "text": "분석 대상과 범위"}, {"type": "p", "text": case.get("scope", "")},
        {"type": "table", "header": ["목표", "영역", "성공 기준", "상태"], "widths": [0.34, 0.1, 0.4, 0.16],
         "rows": [[g["text"], g.get("domain", ""), g.get("success_criteria", ""),
                   {"proven": "입증", "open": "진행 중", "unprovable": "입증 불가", "abandoned": "중단"}.get(g["status"], g["status"])]
                  for g in goals], "caption": "조사 목표와 달성 상태"},
        {"type": "h2", "text": "수행 작업 (에이전트별)"},
        {"type": "table", "header": ["#", "담당", "목적", "결과 요약"], "widths": [0.05, 0.13, 0.37, 0.45],
         "rows": [[str(i["id"]), ROLE_KO.get(i["worker_role"], i["worker_role"]), i["objective"], i.get("summary") or i["status"]]
                  for i in intents.values()], "caption": "오케스트레이터가 배정한 작업 (intent)"},
        {"type": "h2", "text": "호스트 보호 및 안전 조치"}, todo("스냅샷·네트워크 격리·정리 내역"),
    ]
    ch.append({"title": "분석 개요", "blocks": overview_blocks})

    if primary:
        label = {"path": "파일 경로", "md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "imphash": "Imphash",
                 "size": "파일 크기", "format": "파일 형식", "compile_time": "컴파일 시각", "export": "Export",
                 "packer": "패킹 여부", "signature": "서명", "os": "운영체제", "ip": "IP", "acquired_at": "수집 시각",
                 "acquired_by": "수집자", "source": "출처"}
        info_rows = [["이름", primary["value"]]] + [[label.get(k, k), str(v)] for k, v in attrs.items()]
        ch.append({"title": "기본 정보", "blocks": [
            {"type": "table", "header": ["항목", "값"], "rows": info_rows, "widths": [0.22, 0.78],
             "mono_cols": [1], "caption": "분석 대상 기본 정보"}]})

    if ctype in ("malware", "mixed") or by_role("malware-static", "malware-dynamic", "triage"):
        ch.append({"title": "정적 분석 — 주요 로직", "short": "정적 분석",
                   "blocks": section(("triage", "malware-static"))})
        if static_only:
            pass  # 실행 금지 케이스: 동적 분석 장을 만들지 않고 결론의 '한계'에 명시
        else:
            dyn = []
            if superseded:
                dyn += [{"type": "callout", "kind": "note", "title": "재분석",
                         "lines": [_superseded_line(i) for i in superseded]
                         + ["이 장은 스냅샷 복원 후 처음부터 다시 수행한 결과만 담는다. 이전 시도 대비 추가로 확인한 범위는 아래 서술에 표시한다."]}]
            if cons.get("network"):
                dyn.append({"type": "small", "text": "실행 조건: VM 네트워크 어댑터 끊김 · FakeNet 응답만 사용 · 호스트 저장 없음"
                            + (" · 랜섬웨어는 미끼 파일 폴더에서만 실행" if cons.get("ransomware_decoy_only") else "")})
            ch.append({"title": "동적 분석", "blocks": section(("malware-dynamic",), dyn)})

    tl = bundle.get("timeline", [])
    if ctype in ("incident", "mixed") or by_role("forensics") or tl:
        fb = []
        if tl:
            fb += [{"type": "h2", "text": "통합 타임라인"},
                   {"type": "table", "header": ["시각 (UTC)", "호스트", "출처", "이벤트"],
                    "widths": [0.2, 0.12, 0.16, 0.52], "mono_cols": [0], "font_size": 7.8,
                    "rows": [[t["ts"], t.get("host") or "", t.get("source") or "",
                              (t["event"] + (f" — {t['detail']}" if t.get("detail") else ""))] for t in tl],
                    "caption": "통합 타임라인 (포렌식·동적 분석·로그)"}]
        fb = section(("forensics",), fb)
        fb += [{"type": "h3", "text": "조사 체크리스트", "toc": True}, todo("후속 조사 체크리스트 (bullets)")]
        ch.append({"title": "디지털 포렌식 분석", "short": "포렌식", "blocks": fb})

    hb = section(("threat-hunter",))
    for art in bundle.get("artifacts", []):
        if art["kind"] in ("yara", "sigma"):
            p = Path(art["path"])
            text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else f"(파일 없음: {p})"
            hb += [{"type": "h2", "text": f"{art['kind'].upper()} 규칙 — {art['caption']}"},
                   {"type": "code", "text": text}]
    ch.append({"title": "위협 헌팅", "blocks": hb})

    attack = defaultdict(list)
    for n in confirmed + unverified:
        for t in n.get("attack_ids") or []:
            attack[t].append(n)
    ti = [todo("공개 위협 정보 매칭·귀속 판단 (표: 지표/특징 ↔ 공개 정보)")]
    if attack:
        ti += [{"type": "h2", "text": "MITRE ATT&CK"},
               {"type": "table", "header": ["ID", "근거 (결과)", "확인"], "widths": [0.14, 0.68, 0.18],
                "mono_cols": [0],
                "rows": [[t, " / ".join(n["title"] for n in ns),
                          "직접" if any(n["status"] == "confirmed" for n in ns) else "미확정"]
                         for t, ns in sorted(attack.items())],
                "caption": "ATT&CK 매핑 ('직접' = Judge 확정 결과에 근거)"}]
    ch.append({"title": "위협 인텔리전스 연결 매칭", "short": "위협 인텔리전스", "blocks": ti})

    ioc_rows = []
    for e in ents:
        if e["kind"] not in IOC_KINDS:
            continue
        src = "직접" if e.get("first_seen_intent") else "공개 보고서"
        ioc_rows.append([IOC_KO[e["kind"]], defang(e["kind"], e["value"]), (e.get("attrs") or {}).get("source", src)])
        a = e.get("attrs") or {}
        for h in ("sha256", "md5", "sha1"):
            if a.get(h) and e["kind"] in ("sample", "file"):
                hn = {"sha256": "SHA-256", "md5": "MD5", "sha1": "SHA-1"}[h]
                ioc_rows.append([f"{hn} ({Path(e['value']).name[:24]})", a[h], src])
    ch.append({"title": "침해 지표 (IOC)", "blocks": [
        {"type": "table", "header": ["유형", "지표", "출처"], "widths": [0.18, 0.67, 0.15], "mono_cols": [1],
         "rows": ioc_rows or [["-", "추출된 지표 없음", "-"]], "caption": "IOC 목록"}]})

    concl = [todo("결론 1문단"), {"type": "h2", "text": "즉시 조치"}, todo("bullets"),
             {"type": "h2", "text": "예방"}, todo("bullets")]
    limits = [f"(미해결) {u['title']}" for u in unknowns] + \
             [f"(미확정) {n['title']} — {VERDICT_KO.get(n['status'])}" for n in unverified]
    if static_only:
        limits.insert(0, "사용자 지시에 따라 샘플을 실행하지 않았다(정적 분석만). 런타임에만 드러나는 동작은 확인 범위 밖이다.")
    if limits:
        concl += [{"type": "h2", "text": "한계 및 추가 분석 권고"}, {"type": "bullets", "items": limits}]
    concl += [{"type": "h2", "text": "참고 자료"}, todo("참고 자료 목록")]
    ch.append({"title": "결론 및 대응 권고", "short": "결론", "blocks": concl})

    # appendices
    jrows = []
    jhist = defaultdict(list)
    for j in bundle.get("judgments", []):
        jhist[j["finding_id"]].append(j)
    for n in findings:
        last = jhist[n["id"]][-1] if jhist[n["id"]] else None
        jrows.append([str(n["id"]), n["title"], VERDICT_KO.get(n["status"], n["status"]),
                      (last or {}).get("rationale", "") + ("" if not (last or {}).get("required_evidence") else
                                                           " / 필요: " + ", ".join(last["required_evidence"]))])
    ch.append({"title": "판정(Judge) 기록", "appendix": True, "blocks": [
        {"type": "p", "text": "모든 결과는 작업 에이전트가 제출한 뒤 독립된 판정 에이전트(Judge)가 근거를 검토해 확정·기각·보강 요청으로 판정하였다."},
        {"type": "table", "header": ["#", "결과", "판정", "판정 근거"], "widths": [0.05, 0.38, 0.13, 0.44],
         "rows": jrows or [["-", "-", "-", "-"]], "caption": "결과별 판정 기록"}]})
    env = bundle.get("env_changes", [])
    ch.append({"title": "분석 환경 변경과 복원", "appendix": True, "blocks": [
        {"type": "table", "header": ["변경", "복원"], "rows": [[e["change"], e["restore"]] for e in env] or [["-", "-"]],
         "caption": "환경 변경 기록"}]})
    if loose_figs:
        ch[0]["blocks"] += [{"type": "image", "path": a["path"], "caption": a["caption"]} for a in loose_figs[:1]]
    return {"template": template, "meta": meta, "chapters": ch}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--template", default="report", choices=["report", "guide"])
    a = ap.parse_args(argv)
    bundle = json.loads(Path(a.bundle).read_text(encoding="utf-8"))
    spec = build(bundle, a.template)
    Path(a.out).write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    n_todo = json.dumps(spec, ensure_ascii=False).count("[TODO]")
    print(json.dumps({"spec": a.out, "chapters": len(spec["chapters"]), "todo_markers": n_todo}, ensure_ascii=False))


if __name__ == "__main__":
    main()
