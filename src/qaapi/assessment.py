"""Pure assessment functions shared by every party: the control plane, an operator's evidence node and a
regulator's client all evaluate the same rules with the same code. They differ only in what they can see.

What the evaluator can see, per record:
  * ``fields`` = the full content (custodial control plane; operator node);
  * ``fields`` = the disclosed subset (regulator client);
  * ``fields`` = None: seals only (control plane of an operator-hosted operation).

Rule result vocabulary:
  pass / fail          evaluated
  indeterminate        a field the rule needs is not recorded, or not disclosed to this evaluator
  pending_disclosure   the evaluator holds seals only; the regulator's client completes the check
and, per result, a basis: "verified" (every field used is visible to the party the result is reported to) or
"attested" (evaluated on fields withheld from that party).
"""

from __future__ import annotations

from datetime import UTC, datetime

from qaapi.mapping import Mapping

STATUS_ORDER = ("not_met", "pending_disclosure", "not_disclosed", "partial", "met")


def _t(s: str) -> datetime:
    t = datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _visible(scope_fields, f: str) -> bool:
    return scope_fields is None or "*" in scope_fields or f in scope_fields


def rule_results(m: Mapping, record_type: str, fields: dict | None, outbound_types, inbound_types,
                 visible=None, *, disclosed_only: bool = False) -> list[dict]:
    """Every applicable pathway rule for one record.

    ``visible``: the fields of this record type the reporting party may see (None = all).
    ``disclosed_only``: ``fields`` holds only what was disclosed, so an absent field means "not disclosed"."""
    out = []
    for rule in m.rules.values():
        if rule.record_type != record_type:
            continue
        basis = "verified" if all(_visible(visible, f) for f in rule.fields_used) else "attested"
        base = {"rule": rule.id, "title": rule.title, "basis": basis}
        if fields is None and rule.fields_used:
            out.append(base | {"result": "pending_disclosure", "detail": "content held by the operator"})
            continue
        fields_ = fields or {}
        missing = [f for f in rule.condition_fields if f not in fields_]
        if missing:
            why = "not disclosed" if disclosed_only else "not recorded"
            out.append(base | {"result": "indeterminate", "detail": f"{', '.join(missing)} {why}"})
            continue
        if any(fields_[f] != v for f, v in rule.where):
            continue  # condition not met: the rule does not apply to this record
        if disclosed_only and any(f not in fields_ for f in rule.required_fields):
            gone = [f for f in rule.required_fields if f not in fields_]
            out.append(base | {"result": "indeterminate", "detail": f"{', '.join(gone)} not disclosed"})
            continue
        ok, detail = rule.check(fields_, list(outbound_types), list(inbound_types))
        out.append(base | {"result": "pass" if ok else "fail", "detail": detail})
    return out


def assess(m: Mapping, records: list[dict], frameworks: list[str], *, scope: dict | None = None,
           checks: dict | None = None, now: datetime | None = None, disclosed_only: bool = False) -> dict:
    """Requirement-by-requirement alignment.

    ``records``: dicts with record_id, record_type, occurred_at, fields (dict or None), outbound_types,
    inbound_types. ``scope``: a grant scope - evidence outside it is reported not_disclosed, never missing."""
    now = now or datetime.now(UTC)
    checks = checks or {}
    counts: dict[str, int] = {}
    latest: dict[str, datetime] = {}
    per_rule: dict[str, dict] = {k: {"pass": 0, "fail": [], "indeterminate": [], "pending": 0, "basis": set()}
                                 for k in m.rules}
    for r in records:
        t = r["record_type"]
        counts[t] = counts.get(t, 0) + 1
        at = _t(r["occurred_at"])
        latest[t] = max(latest.get(t, at), at)
        vis = None if scope is None else scope.get(t, [])
        for res in rule_results(m, t, r.get("fields"), r.get("outbound_types", []), r.get("inbound_types", []),
                                vis, disclosed_only=disclosed_only):
            pr = per_rule[res["rule"]]
            pr["basis"].add(res["basis"])
            if res["result"] == "pass":
                pr["pass"] += 1
            elif res["result"] == "fail":
                pr["fail"].append(r["record_id"])
            elif res["result"] == "pending_disclosure":
                pr["pending"] += 1
            else:
                pr["indeterminate"].append(r["record_id"])
    reqs = []
    for req in m.requirements:
        if req.framework not in frameworks:
            continue
        ev, problems, hidden, pending = {}, [], [], False
        for e in req.evidence:
            if scope is not None and e not in scope:
                ev[e] = "not_in_grant"
                hidden.append(e)
                continue
            ev[e] = counts.get(e, 0)
            if not ev[e]:
                problems.append(f"no {e} records in the period")
            elif req.max_age_days is not None and (now - latest[e]).total_seconds() / 86400 > req.max_age_days:
                problems.append(f"latest {e} is {(now - latest[e]).days} days old (limit {req.max_age_days:g})")
        rules = {}
        for rid in req.rules:
            rule, pr = m.rules[rid], per_rule[rid]
            needs = {rule.record_type} | ({rule.ref_type} if rule.ref_type else set())
            if scope is not None and not needs <= set(scope):
                rules[rid] = {"result": "not_in_grant"}
                hidden.append(rid)
                continue
            if pr["fail"]:
                res = "fail"
                problems.append(f"{rid} fails on {len(pr['fail'])} record(s): {rule.title}")
            elif pr["pending"]:
                res, pending = "pending_disclosure", True
            elif pr["indeterminate"] and not pr["pass"]:
                res = "indeterminate"
            else:
                res = "pass" if pr["pass"] else "not_applicable"
            rules[rid] = {"result": res, "passed": pr["pass"], "failed": pr["fail"],
                          "indeterminate": pr["indeterminate"], "pending": pr["pending"],
                          "basis": sorted(pr["basis"])}
        chk = {c: bool(checks.get(c, False)) for c in req.checks}
        problems += [f"integrity check {c} fails" for c, ok in chk.items() if not ok]
        stale = any("days old" in p for p in problems)
        failed = any(r.get("result") == "fail" for r in rules.values()) or not all(chk.values()) or stale
        present = [e for e in req.evidence if isinstance(ev.get(e), int) and ev[e] > 0]
        if failed:
            status = "not_met"
        elif pending:
            status = "pending_disclosure"
        elif hidden:
            status = "not_disclosed"
        elif len(present) == len(req.evidence):
            status = "met" if not any(r.get("result") == "indeterminate" for r in rules.values()) else "partial"
        else:
            status = "partial" if present else "not_met"
        reqs.append({"id": req.id, "framework": req.framework, "ref": req.ref, "title": req.title,
                     "status": status, "evidence": ev, "rules": rules, "checks": chk, "problems": problems,
                     "not_disclosed": hidden, "max_age_days": req.max_age_days})
    summary: dict[str, int] = {}
    for r in reqs:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    by_framework: dict[str, dict] = {}
    for r in reqs:
        f = by_framework.setdefault(r["framework"], {"title": m.frameworks[r["framework"]]["title"]})
        f[r["status"]] = f.get(r["status"], 0) + 1
    return {"frameworks": frameworks, "summary": summary, "by_framework": by_framework, "requirements": reqs}


def coverage(m: Mapping, scope: dict, frameworks: list[str]) -> dict:
    """Is a grant sufficient for a regulator to assess these frameworks? Run it before signing a grant.

    covered: every record type and field the requirement needs is disclosed (results are "verified");
    partial: the record types are disclosed but some fields the rules need are not (the regulator sees
             "attested" results in custodial mode, "indeterminate" in operator-hosted mode);
    not_covered: a record type the requirement needs is outside the grant."""
    out = []
    for req in m.requirements:
        if req.framework not in frameworks:
            continue
        types, fields_needed = set(req.evidence), {}
        for rid in req.rules:
            rule = m.rules[rid]
            types.add(rule.record_type)
            if rule.ref_type:
                types.add(rule.ref_type)
            fields_needed.setdefault(rule.record_type, set()).update(rule.fields_used)
        missing_types = sorted(t for t in types if t not in scope)
        missing_fields = {t: sorted(f for f in fs if not _visible(scope.get(t), f))
                          for t, fs in fields_needed.items() if t in scope}
        missing_fields = {t: fs for t, fs in missing_fields.items() if fs}
        status = "not_covered" if missing_types else ("partial" if missing_fields else "covered")
        out.append({"id": req.id, "framework": req.framework, "ref": req.ref, "title": req.title, "status": status,
                    "missing_record_types": missing_types, "missing_fields": missing_fields})
    summary: dict[str, int] = {}
    for r in out:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    return {"frameworks": frameworks, "summary": summary, "requirements": out}
