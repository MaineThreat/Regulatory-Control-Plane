"""Regulatory mapping: record types, decision-pathway rules, frameworks, requirements and industry profiles
(config/regulatory_map.toml).

The mapping is validated when it is loaded: every requirement must name a known framework, evidence type, rule and
check, every rule a known record type and field, and every industry profile known frameworks. A typo fails at
start-up instead of silently reporting an obligation as met.

Rule kinds (``requires``):
  ref_type / direction            the record cites (outbound) or is cited by (inbound) a record of that type
  within_days | within_hours      ``to_field`` - ``from_field`` is at most the limit (reporting deadlines)
  field / equals                  a field has a required value (e.g. effectiveness_verified = true)
  present                         the listed fields are recorded and non-empty
``applies_to`` selects records by type and, optionally, ``where`` = {field: value, ...} (all must match).
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from qaapi.paths import ROOT

MAP_FILE = ROOT / "config" / "regulatory_map.toml"
CHECKS = {"chain_integrity": "every envelope hash, link and operator signature verifies (custodial: and every "
                             "commitment over the stored fields); nothing removed since the first record",
          "anchored": "the control plane has countersigned the operation's current head"}
FRAMEWORK_KINDS = {"law", "regulation", "standard", "guidance", "supervisory_guidance", "framework"}
FRAMEWORK_STATUS = {"in_force", "phased", "draft", "voluntary"}


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    record_type: str
    where: tuple[tuple[str, object], ...] = ()
    ref_type: str | None = None
    direction: str = "outbound"
    within_days: float | None = None
    from_field: str | None = None
    to_field: str | None = None
    value_field: str | None = None
    equals: object = None
    present: tuple[str, ...] = ()

    @property
    def kind(self) -> str:
        if self.ref_type:
            return "ref"
        if self.within_days is not None:
            return "interval"
        if self.value_field:
            return "value"
        return "present"

    @property
    def condition_fields(self) -> list[str]:
        return [f for f, _ in self.where]

    @property
    def required_fields(self) -> list[str]:
        return [f for f in (self.from_field, self.to_field, self.value_field) if f] + list(self.present)

    @property
    def fields_used(self) -> list[str]:
        return self.condition_fields + self.required_fields

    def to_public(self) -> dict:
        return {"id": self.id, "title": self.title, "record_type": self.record_type, "kind": self.kind,
                "where": dict(self.where), "ref_type": self.ref_type, "direction": self.direction,
                "within_days": self.within_days, "from_field": self.from_field, "to_field": self.to_field,
                "field": self.value_field, "equals": self.equals, "present": list(self.present)}

    def check(self, fields: dict, outbound_types, inbound_types) -> tuple[bool, str]:
        """Evaluate the requirement part. The caller has established that the rule applies and that every field
        in ``required_fields`` is available in ``fields``."""
        if self.kind == "ref":
            pool = outbound_types if self.direction == "outbound" else inbound_types
            ok = self.ref_type in pool
            verb = "cites" if self.direction == "outbound" else "is cited by"
            return ok, (f"{verb} a {self.ref_type} record" if ok else f"no linked {self.ref_type} record ({self.direction})")
        if self.kind == "interval":
            a, b = fields.get(self.from_field), fields.get(self.to_field)
            if a in (None, "") or b in (None, ""):
                return False, f"{self.to_field if b in (None, '') else self.from_field} not recorded"
            days = (_t(b) - _t(a)).total_seconds() / 86400
            ok = 0 <= days <= self.within_days
            limit = f"{self.within_days * 24:g} h" if self.within_days < 2 else f"{self.within_days:g} days"
            took = f"{days * 24:.1f} h" if self.within_days < 2 else f"{days:.1f} days"
            return ok, f"{self.from_field} -> {self.to_field}: {took} (limit {limit})"
        if self.kind == "value":
            v = fields.get(self.value_field)
            ok = v == self.equals
            return ok, f"{self.value_field} = {v!r}" + ("" if ok else f" (required {self.equals!r})")
        missing = [f for f in self.present if fields.get(f) in (None, "", [])]
        return not missing, ("all recorded: " + ", ".join(self.present)) if not missing else f"missing {missing}"


@dataclass(frozen=True)
class Requirement:
    id: str
    framework: str
    ref: str
    title: str
    evidence: tuple[str, ...]
    rules: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()
    max_age_days: float | None = None


@dataclass
class Mapping:
    record_types: dict[str, dict]
    rules: dict[str, Rule]
    frameworks: dict[str, dict]
    requirements: list[Requirement] = field(default_factory=list)
    industries: dict[str, dict] = field(default_factory=dict)

    def fields_of(self, record_type: str) -> list[str]:
        return list(self.record_types[record_type]["fields"])

    def frameworks_for(self, industries) -> list[str]:
        out: list[str] = []
        for i in industries:
            for f in self.industries[i]["frameworks"]:
                if f not in out:
                    out.append(f)
        return out

    def public(self) -> dict:
        return {"record_types": self.record_types,
                "pathway_rules": [r.to_public() for r in self.rules.values()],
                "checks": CHECKS,
                "frameworks": self.frameworks,
                "industries": self.industries,
                "requirements": [r.__dict__ for r in self.requirements],
                "counts": {"frameworks": len(self.frameworks), "requirements": len(self.requirements),
                           "industries": len(self.industries), "record_types": len(self.record_types),
                           "pathway_rules": len(self.rules)},
                "disclaimer": "Illustrative engineering interpretations of the cited provisions, not legal advice. "
                              "The catalogue is broad but not exhaustive; deadlines and thresholds must be confirmed "
                              "against the current text and any national implementation."}


def _rule(r: dict, types: dict) -> Rule:
    a, q = r["applies_to"], r["requires"]
    rtype = a["record_type"]
    if rtype not in types:
        raise ValueError(f"pathway rule {r['id']} applies to unknown record type {rtype}")
    where = dict(a.get("where", {}))
    if a.get("field"):  # legacy single condition
        where[a["field"]] = a.get("equals")
    known = set(types[rtype]["fields"])
    for f in where:
        if f not in known:
            raise ValueError(f"pathway rule {r['id']} conditions on unknown field {f}")
    within = q.get("within_days")
    if q.get("within_hours") is not None:
        within = q["within_hours"] / 24
    rule = Rule(r["id"], r["title"], rtype, tuple(sorted(where.items())), q.get("ref_type"),
                q.get("direction", "outbound"), within, q.get("from_field"), q.get("to_field"), q.get("field"),
                q.get("equals"), tuple(q.get("present", [])))
    kinds = [bool(rule.ref_type), within is not None, bool(rule.value_field), bool(rule.present)]
    if sum(kinds) != 1:
        raise ValueError(f"pathway rule {r['id']} must require exactly one of ref_type, within_days/hours, field, present")
    if rule.ref_type and rule.ref_type not in types:
        raise ValueError(f"pathway rule {r['id']} requires unknown record type {rule.ref_type}")
    if rule.direction not in ("outbound", "inbound"):
        raise ValueError(f"pathway rule {r['id']}: direction must be outbound or inbound")
    if within is not None and not (rule.from_field and rule.to_field):
        raise ValueError(f"pathway rule {r['id']}: an interval needs from_field and to_field")
    for f in rule.required_fields:
        if f not in known:
            raise ValueError(f"pathway rule {r['id']} requires unknown field {f} of {rtype}")
    return rule


def parse(doc: dict) -> Mapping:
    types = doc["record_types"]
    for k, t in types.items():
        unknown = set(t.get("personal_data", [])) - set(t["fields"])
        if unknown:
            raise ValueError(f"record type {k}: personal_data names unknown fields {sorted(unknown)}")
    rules = {}
    for r in doc.get("pathway_rules", []):
        if r["id"] in rules:
            raise ValueError(f"duplicate pathway rule {r['id']}")
        rules[r["id"]] = _rule(r, types)
    frameworks = doc["frameworks"]
    for k, f in frameworks.items():
        if f.get("kind", "regulation") not in FRAMEWORK_KINDS or f.get("status", "in_force") not in FRAMEWORK_STATUS:
            raise ValueError(f"framework {k}: unknown kind or status")
    reqs = []
    for r in doc.get("requirements", []):
        req = Requirement(r["id"], r["framework"], r["ref"], r["title"], tuple(r.get("evidence", [])),
                          tuple(r.get("rules", [])), tuple(r.get("checks", [])), r.get("max_age_days"))
        if req.framework not in frameworks:
            raise ValueError(f"requirement {req.id}: unknown framework {req.framework}")
        bad = [e for e in req.evidence if e not in types] + [x for x in req.rules if x not in rules] + \
              [c for c in req.checks if c not in CHECKS]
        if bad:
            raise ValueError(f"requirement {req.id} refers to unknown evidence/rules/checks {bad}")
        if not (req.evidence or req.rules or req.checks):
            raise ValueError(f"requirement {req.id} is supported by nothing")
        if req.max_age_days is not None and not req.evidence:
            raise ValueError(f"requirement {req.id}: max_age_days needs evidence types")
        reqs.append(req)
    if len({r.id for r in reqs}) != len(reqs):
        raise ValueError("duplicate requirement ids")
    used = {r.framework for r in reqs}
    empty = sorted(set(frameworks) - used)
    if empty:
        raise ValueError(f"frameworks with no requirements: {empty}")
    industries = doc.get("industries", {})
    for k, ind in industries.items():
        bad = [f for f in ind["frameworks"] if f not in frameworks]
        if bad:
            raise ValueError(f"industry {k} names unknown frameworks {bad}")
        bad = [t for t in ind.get("record_types", []) if t not in types]
        if bad:
            raise ValueError(f"industry {k} names unknown record types {bad}")
    return Mapping(types, rules, frameworks, reqs, industries)


@lru_cache(maxsize=4)
def load(path: str | Path = MAP_FILE) -> Mapping:
    return parse(tomllib.loads(Path(path).read_text()))
