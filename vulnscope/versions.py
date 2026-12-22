"""Comparing software versions the way vendors write them (1.2.10 > 1.2.9, 8.9p1 > 8.9, 2.0.0-rc1 < 2.0.0), and
checking them against the ranges vulnerability databases use, and scoring CVSS 3.x vectors."""
from __future__ import annotations

import math
import re

_PRE = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "pre": -1, "c": -1, "rc": -1}


def key(v: str) -> tuple:
    """A sort key. Numbers compare as numbers; alpha/beta/rc sort before the release; anything else (p1, patch
    letters) sorts after it."""
    v = v.strip().lower().lstrip("v")
    v = re.sub(r"^\d+!", "", v)  # epochs
    v = v.split("+")[0]
    parts: list = []
    for num, word in re.findall(r"(\d+)|([a-z]+)", v):
        if num:
            parts.append((1, int(num), ""))
        else:
            parts.append((0, _PRE[word], "") if word in _PRE else (2, 0, word))
    n = 0
    while n < len(parts) and parts[n][0] == 1:
        n += 1
    release, rest = parts[:n], parts[n:]
    while release and release[-1] == (1, 0, ""):
        release.pop()  # 1.2.0 == 1.2, and 2.0.0-rc1 compares as 2-rc1
    return tuple(release + rest) + ((1, -1, ""),)  # a release sorts after its pre-releases


def cmp(a: str, b: str) -> int:
    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def in_range(v: str, start_incl: str = "", start_excl: str = "", end_incl: str = "", end_excl: str = "") -> bool:
    """NVD-style ranges: any bound may be missing."""
    if start_incl and cmp(v, start_incl) < 0:
        return False
    if start_excl and cmp(v, start_excl) <= 0:
        return False
    if end_incl and cmp(v, end_incl) > 0:
        return False
    if end_excl and cmp(v, end_excl) >= 0:
        return False
    return True


def osv_affected(v: str, affected: dict) -> bool:
    """OSV: listed versions, or ECOSYSTEM/SEMVER ranges of introduced / fixed / last_affected events."""
    if v in affected.get("versions", []):
        return True
    for r in affected.get("ranges", []):
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        hit = False
        for ev in r.get("events", []):
            if "introduced" in ev and (ev["introduced"] == "0" or cmp(v, ev["introduced"]) >= 0):
                hit = True
            elif "fixed" in ev and hit and cmp(v, ev["fixed"]) >= 0:
                hit = False
            elif "last_affected" in ev and hit and cmp(v, ev["last_affected"]) > 0:
                hit = False
        if hit:
            return True
    return False


def osv_fixed(affected: dict) -> list[str]:
    return [ev["fixed"] for r in affected.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev]


# ---------- CVSS 3.x base score (FIRST's specification) ----------
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "UI": {"N": 0.85, "R": 0.62},
      "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0}, "A": {"H": 0.56, "L": 0.22, "N": 0}}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3(vector: str) -> float | None:
    """The base score of a CVSS:3.0/3.1 vector, or None if it isn't one."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        exploit = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + exploit), 10)) if scope_changed else _roundup(min(impact + exploit, 10))


def severity(score: float | None) -> str:
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"
