"""Exposure Stage 1 service — FastAPI implementation."""

import json
import os
import re
import hashlib
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
import uvicorn

app = FastAPI()

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

STATE_DIR = Path("/data")
STATE_FILE = STATE_DIR / "state.json"

VERSION_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

FIX_BY_OFFSETS = {90: 7, 70: 30, 40: 90, 0: 180}

VALID_LIMIT_RANGE = (1, 500)
DEFAULT_LIMIT = 100

# ---------------------------------------------------------------------------
# Version helpers
# ---------------------------------------------------------------------------

def parse_version(v: str) -> tuple[int, int, int] | None:
    if not isinstance(v, str):
        return None
    m = VERSION_RE.match(v)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_cmp(a: tuple[int, int, int], b: tuple[int, int, int]) -> int:
    for x, y in zip(a, b):
        if x < y:
            return -1
        if x > y:
            return 1
    return 0


def version_in_range(v_str: str, rng: dict | list) -> bool:
    vt = parse_version(v_str)
    if vt is None:
        return False
    if isinstance(rng, list):
        return any(version_in_range(v_str, r) for r in rng)
    introduced = rng.get("introduced")
    fixed = rng.get("fixed")
    if introduced is not None:
        it = parse_version(introduced)
        if it is None or version_cmp(vt, it) < 0:
            return False
    if fixed is not None:
        ft = parse_version(fixed)
        if ft is None or version_cmp(vt, ft) >= 0:
            return False
    return True


def fix_by_offset(severity: int) -> int:
    for threshold, offset in sorted(FIX_BY_OFFSETS.items(), reverse=True):
        if severity >= threshold:
            return offset
    return 180


# ---------------------------------------------------------------------------
# Persistent state
# ---------------------------------------------------------------------------

class State:
    def __init__(self) -> None:
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, dict[str, int]] = {}
        self.advisories: dict[str, dict] = {}
        self.exposures: dict[str, dict] = {}
        self.plans: dict[int, dict] = {}
        self.tokens: dict[str, dict] = {}
        self.idempotency: dict[str, dict] = {}
        self.highest_accepted_day: int = 0
        self.feed_token: str | None = None
        self.scanner_token: str | None = None
        self.ops_token: str | None = None
        self.held_tokens: set[str] = set()

    def to_dict(self) -> dict:
        d = {
            "format": "exposure-state-v1",
            "teams": self.teams,
            "deployments": self.deployments,
            "releases": self.releases,
            "advisories": self.advisories,
            "exposures": self.exposures,
            "plans": {str(k): v for k, v in self.plans.items()},
            "tokens": self.tokens,
            "idempotency": self.idempotency,
            "held_tokens": sorted(self.held_tokens),
            "highest_accepted_day": self.highest_accepted_day,
            "feed_token": self.feed_token,
            "scanner_token": self.scanner_token,
            "ops_token": self.ops_token,
        }
        payload = json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
        d["checksum"] = hashlib.sha256(payload).hexdigest()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "State":
        s = cls()
        s.teams = d.get("teams", {})
        s.deployments = d.get("deployments", {})
        s.releases = d.get("releases", {})
        s.advisories = d.get("advisories", {})
        s.exposures = d.get("exposures", {})
        s.plans = {int(k): v for k, v in d.get("plans", {}).items()}
        s.tokens = d.get("tokens", {})
        s.idempotency = d.get("idempotency", {})
        s.highest_accepted_day = d.get("highest_accepted_day", 0)
        s.held_tokens = set(d.get("held_tokens", []))
        s.feed_token = d.get("feed_token")
        s.scanner_token = d.get("scanner_token")
        s.ops_token = d.get("ops_token")
        return s

    def save(self) -> None:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict(), separators=(",", ":")))
        tmp.replace(STATE_FILE)

    @classmethod
    def load(cls) -> "State":
        if STATE_FILE.exists():
            try:
                return cls.from_dict(json.loads(STATE_FILE.read_text()))
            except Exception:
                pass
        return cls()


STATE = State.load()


def save_state() -> None:
    STATE.save()


# ---------------------------------------------------------------------------
# Error helpers
# ---------------------------------------------------------------------------

def err(code: str, message: str, status: int = 400) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message}},
    )


def validation_failed(message: str) -> JSONResponse:
    return err("validation_failed", message, 422)


# ---------------------------------------------------------------------------
# Caller / auth
# ---------------------------------------------------------------------------

class _HTTPError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status = status
        self.code = code
        self.message = message


def _http(status: int, code: str, message: str) -> _HTTPError:
    return _HTTPError(status, code, message)


def resolve_caller(auth: str | None) -> tuple[str, str | None]:
    """Return (caller_type, team_id) from Authorization header, or raise 401."""
    if not auth or not auth.startswith("Bearer "):
        raise _http(401, "unauthenticated", "missing or invalid authorization header")
    token = auth[7:]
    info = STATE.tokens.get(token)
    if info is None:
        raise _http(401, "unauthenticated", "unknown token")
    return info["type"], info.get("team_id")


def check_can(caller_type: str, allowed: set[str]) -> None:
    if caller_type not in allowed:
        raise _http(403, "forbidden", f"{caller_type} may not perform this action")


def require_id(val: Any, field: str) -> str:
    if not isinstance(val, str) or not ID_RE.match(val):
        raise _http(422, "validation_failed", f"invalid {field}")
    return val


def require_version(val: Any, field: str) -> str:
    if not isinstance(val, str) or parse_version(val) is None:
        raise _http(422, "validation_failed", f"invalid {field}")
    return val


def require_package(val: Any, field: str) -> str:
    if not isinstance(val, str) or not PACKAGE_RE.match(val):
        raise _http(422, "validation_failed", f"invalid {field}")
    return val


def require_day(val: Any, field: str = "day") -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise _http(422, "validation_failed", f"invalid {field}")
    return val


def no_extra_fields(obj: dict, allowed: set[str], field: str = "body") -> None:
    for k in obj:
        if k not in allowed:
            raise _http(422, "validation_failed", f"unknown field {k!r} in {field}")


@app.exception_handler(_HTTPError)
async def http_error_handler(request: Request, exc: _HTTPError):
    return err(exc.code, exc.message, exc.status)


@app.exception_handler(StarletteHTTPException)
async def http_exc_handler(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404:
        code = "not_found"
    elif exc.status_code == 405:
        code = "method_not_allowed"
    else:
        code = "error"
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": code, "message": str(exc.detail)}},
    )


# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------

def idem_key_from_header(val: str | None) -> str:
    if val is None:
        raise _http(422, "validation_failed", "missing Idempotency-Key")
    if not isinstance(val, str) or not (1 <= len(val) <= 200):
        raise _http(422, "validation_failed", "invalid Idempotency-Key")
    return val


def idem_body_hash(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def idem_check(caller_id: str, key: str | None, path: str, body: dict) -> dict | None:
    """Returns cached response dict if this key+body was seen, else None.
    Raises 409 if key seen with different body/path."""
    if key is None:
        return None
    by_key = STATE.idempotency.setdefault(caller_id, {})
    rec = by_key.get(key)
    if rec is None:
        return None
    if rec["path"] != path or rec["body_hash"] != idem_body_hash(body):
        raise _http(409, "idempotency_key_reuse", "idempotency key reused with different body or path")
    return {"status": rec["status"], "body": rec["body"]}


def idem_record(caller_id: str, key: str | None, path: str, body: dict, status: int, resp_body: dict) -> None:
    if key is None:
        return
    by_key = STATE.idempotency.setdefault(caller_id, {})
    by_key[key] = {
        "path": path,
        "body_hash": idem_body_hash(body),
        "status": status,
        "body": resp_body,
    }


# ---------------------------------------------------------------------------
# Exposure computation
# ---------------------------------------------------------------------------

def exposure_key(deployment_id: str, advisory_id: str) -> str:
    return f"{deployment_id}/{advisory_id}"


def advisories_for_package(package: str) -> list[tuple[str, dict]]:
    out = []
    for aid, adv in STATE.advisories.items():
        if adv["package"] == package:
            out.append((aid, adv))
    return out


def recompute_exposures_for_deployment(deployment_id: str, day: int) -> None:
    dep = STATE.deployments.get(deployment_id)
    if dep is None:
        return
    packages = dep.get("packages", {})

    # Close exposures for packages no longer run
    for key in list(STATE.exposures.keys()):
        did, aid = key.split("/", 1)
        if did != deployment_id:
            continue
        adv = STATE.advisories.get(aid)
        if adv is None:
            continue
        if adv["package"] not in packages:
            close_exposure(deployment_id, aid, day)

    # Open/close exposures for packages that are run
    for pkg, version in packages.items():
        for aid, adv in advisories_for_package(pkg):
            if version_in_range(version, adv["ranges"]):
                open_exposure(deployment_id, aid, pkg, version, day)
            else:
                close_exposure(deployment_id, aid, day)


def open_exposure(deployment_id: str, advisory_id: str, package: str, version: str, day: int) -> None:
    key = exposure_key(deployment_id, advisory_id)
    existing = STATE.exposures.get(key)
    if existing is not None and existing.get("closed_day") is None:
        existing["version"] = version
        return  # already open
    adv = STATE.advisories[advisory_id]
    severity = adv["severity"]
    opened_day = day
    fix_by = opened_day + fix_by_offset(severity)
    exploited = adv.get("exploited_day") is not None
    STATE.exposures[key] = {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "package": package,
        "version": version,
        "opened_day": opened_day,
        "fix_by": fix_by,
        "exploited": exploited,
        "closed_day": None,
    }


def close_exposure(deployment_id: str, advisory_id: str, day: int) -> None:
    key = exposure_key(deployment_id, advisory_id)
    existing = STATE.exposures.get(key)
    if existing is not None and existing.get("closed_day") is None:
        existing["closed_day"] = day


def mark_exploited(advisory_id: str) -> None:
    adv = STATE.advisories[advisory_id]
    for key, exp in STATE.exposures.items():
        did, aid = key.split("/", 1)
        if aid == advisory_id and exp.get("closed_day") is None:
            exp["exploited"] = True


# ---------------------------------------------------------------------------
# Plan policy (§14 starting policy)
# ---------------------------------------------------------------------------

def exposure_weight(exp: dict, day: int) -> int:
    adv = STATE.advisories.get(exp["advisory_id"])
    if adv is None:
        return 0
    dep = STATE.deployments.get(exp["deployment_id"])
    if dep is None:
        return 0
    crit = dep["criticality"]
    sev = adv["severity"]
    mult = 1
    if adv.get("exploited_day") is not None and adv["exploited_day"] <= day:
        mult *= 10
    if day > exp["fix_by"]:
        mult *= 5
    return crit * sev * mult


def generate_plan(day: int, slots: int) -> list[dict]:
    """Generate upgrades following the §14 starting policy."""
    upgrades: list[dict] = []
    used_deployment_pkg: set[tuple[str, str]] = set()

    candidates: list[tuple[int, str, str, dict]] = []
    for key, exp in STATE.exposures.items():
        if exp.get("closed_day") is not None:
            continue
        dep_id, adv_id = key.split("/", 1)
        dep = STATE.deployments.get(dep_id)
        if dep is None:
            continue
        # windows include plan's day?
        if (day % 7) not in dep.get("windows", []):
            continue
        adv = STATE.advisories.get(adv_id)
        if adv is None:
            continue
        pkg = adv["package"]
        cur_version = dep.get("packages", {}).get(pkg)
        if cur_version is None:
            continue
        # version in advisory range?
        if not version_in_range(cur_version, adv["ranges"]):
            continue
        # is there a released version newer than current that closes the exposure?
        rels = STATE.releases.get(pkg, {})
        found_close = False
        for rel_ver in rels:
            if version_cmp(parse_version(rel_ver), parse_version(cur_version)) > 0:
                outside = all(not version_in_range(rel_ver, r) for r in adv["ranges"])
                if outside:
                    found_close = True
                    break
        if not found_close:
            continue
        w = exposure_weight(exp, day)
        candidates.append((-w, dep_id, adv_id, exp))

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))

    for _, dep_id, adv_id, exp in candidates:
        if len(upgrades) >= slots:
            break
        adv = STATE.advisories[adv_id]
        pkg = adv["package"]
        dep = STATE.deployments[dep_id]
        cur_version = dep["packages"][pkg]
        if (dep_id, pkg) in used_deployment_pkg:
            continue
        used_deployment_pkg.add((dep_id, pkg))
        # oldest released version newer than current outside every range
        rels = STATE.releases.get(pkg, {})
        cur_vt = parse_version(cur_version)
        best: str | None = None
        best_vt: tuple[int, int, int] | None = None
        for rel_ver in rels:
            rvt = parse_version(rel_ver)
            if rvt is None or cur_vt is None:
                continue
            if version_cmp(rvt, cur_vt) <= 0:
                continue
            if any(version_in_range(rel_ver, r) for r in adv["ranges"]):
                continue
            if best_vt is None or version_cmp(rvt, best_vt) < 0:
                best = rel_ver
                best_vt = rvt
        if best is None:
            continue
        upgrades.append({
            "deployment_id": dep_id,
            "package": pkg,
            "version": best,
        })

    return upgrades


# ---------------------------------------------------------------------------
# Body parsing helper
# ---------------------------------------------------------------------------

async def read_body(request: Request) -> dict:
    try:
        data = await request.json()
    except Exception:
        raise _http(422, "validation_failed", "malformed JSON body")
    if not isinstance(data, dict):
        raise _http(422, "validation_failed", "body must be a JSON object")
    return data


# ---------------------------------------------------------------------------
# GET /health
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return PlainTextResponse("ok", status_code=200)


# ---------------------------------------------------------------------------
# POST /_test/reset
# ---------------------------------------------------------------------------

@app.post("/_test/reset")
async def test_reset(request: Request):
    body = await read_body(request)

    # Top-level no-extra-fields per §4
    no_extra_fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})

    teams = body.get("teams")
    deployments = body.get("deployments")
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")

    if not isinstance(teams, list) or not isinstance(deployments, list):
        return validation_failed("teams and deployments must be lists")
    if not isinstance(feed_token, str) or not feed_token:
        return validation_failed("feed_token must be a non-empty string")
    if not isinstance(scanner_token, str) or not scanner_token:
        return validation_failed("scanner_token must be a non-empty string")
    if not isinstance(ops_token, str) or not ops_token:
        return validation_failed("ops_token must be a non-empty string")

    team_ids: set[str] = set()
    for t in teams:
        if not isinstance(t, dict):
            return validation_failed("each team must be an object")
        no_extra_fields(t, {"team_id", "token"}, "team")
        tid = require_id(t.get("team_id"), "team_id")
        token = t.get("token")
        if not isinstance(token, str) or not token:
            return validation_failed("team token must be a non-empty string")
        if tid in team_ids:
            return validation_failed(f"duplicate team_id {tid}")
        team_ids.add(tid)

    dep_ids: set[str] = set()
    for d in deployments:
        if not isinstance(d, dict):
            return validation_failed("each deployment must be an object")
        no_extra_fields(d, {"deployment_id", "team_id", "criticality", "windows"}, "deployment")
        did = require_id(d.get("deployment_id"), "deployment_id")
        team_id = require_id(d.get("team_id"), "team_id")
        crit = d.get("criticality")
        if not isinstance(crit, int) or isinstance(crit, bool) or not (1 <= crit <= 5):
            return validation_failed("criticality must be an integer 1-5")
        windows = d.get("windows")
        if not isinstance(windows, list) or len(windows) == 0:
            return validation_failed("windows must be a non-empty list")
        seen_w: set[int] = set()
        for w in windows:
            if not isinstance(w, int) or isinstance(w, bool) or not (0 <= w <= 6):
                return validation_failed("window values must be integers 0-6")
            if w in seen_w:
                return validation_failed("duplicate window value")
            seen_w.add(w)
        if team_id not in team_ids:
            return validation_failed(f"deployment {did} references unknown team {team_id}")
        if did in dep_ids:
            return validation_failed(f"duplicate deployment_id {did}")
        dep_ids.add(did)

    # feed_token, scanner_token, ops_token must be distinct non-empty strings
    if not isinstance(feed_token, str) or not feed_token:
        return validation_failed("feed_token must be a non-empty string")
    if not isinstance(scanner_token, str) or not scanner_token:
        return validation_failed("scanner_token must be a non-empty string")
    if not isinstance(ops_token, str) or not ops_token:
        return validation_failed("ops_token must be a non-empty string")
    if feed_token == scanner_token or feed_token == ops_token or scanner_token == ops_token:
        return validation_failed("feed_token, scanner_token, ops_token must be distinct")

    # all tokens (team tokens + feed + scanner + ops) must be mutually distinct
    all_tokens: list[str] = [t["token"] for t in teams] + [feed_token, scanner_token, ops_token]
    if len(all_tokens) != len(set(all_tokens)):
        return validation_failed("all tokens must be distinct")

    # Build new state
    new_state = State()
    for t in teams:
        new_state.teams[t["team_id"]] = {}
        new_state.tokens[t["token"]] = {"type": "team", "team_id": t["team_id"]}
    for d in deployments:
        new_state.deployments[d["deployment_id"]] = {
            "deployment_id": d["deployment_id"],
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": list(d["windows"]),
            "packages": {},
            "last_scan_day": None,
        }
    new_state.tokens[feed_token] = {"type": "feed", "team_id": None}
    new_state.tokens[scanner_token] = {"type": "scanner", "team_id": None}
    new_state.tokens[ops_token] = {"type": "ops", "team_id": None}
    new_state.feed_token = feed_token
    new_state.scanner_token = scanner_token
    new_state.ops_token = ops_token
    new_state.highest_accepted_day = 0

    global STATE
    STATE = new_state
    save_state()

    return Response(status_code=204)


# ---------------------------------------------------------------------------
# POST /_test/import
# ---------------------------------------------------------------------------

@app.post("/_test/import")
async def test_import(request: Request):
    body = await read_body(request)

    # Validate it looks like an export from this service
    expected_keys = {
        "format",
        "teams",
        "deployments",
        "releases",
        "advisories",
        "exposures",
        "plans",
        "tokens",
        "idempotency",
        "held_tokens",
        "highest_accepted_day",
        "feed_token",
        "scanner_token",
        "ops_token",
        "checksum",
    }
    if set(body.keys()) != expected_keys:
        return validation_failed("import document has unexpected top-level fields")

    if body.get("format") != "exposure-state-v1":
        return validation_failed("invalid format marker")

    # Verify checksum
    checksum = body.get("checksum")
    if not isinstance(checksum, str) or len(checksum) != 64:
        return validation_failed("invalid checksum")
    # Recompute from the 14 non-checksum fields
    body_no_checksum = {k: v for k, v in body.items() if k != "checksum"}
    payload = json.dumps(body_no_checksum, sort_keys=True, separators=(",", ":")).encode()
    expected_checksum = hashlib.sha256(payload).hexdigest()
    if checksum != expected_checksum:
        return validation_failed("checksum mismatch")

    # Type sanity checks
    if not isinstance(body.get("teams"), dict):
        return validation_failed("teams must be an object")
    for tid, tval in body["teams"].items():
        if not isinstance(tid, str) or not ID_RE.match(tid):
            return validation_failed(f"invalid team_id {tid!r}")
        if not isinstance(tval, dict) or tval != {}:
            return validation_failed(f"team {tid!r} must be an empty object")

    if not isinstance(body.get("deployments"), dict):
        return validation_failed("deployments must be an object")
    for did, dval in body["deployments"].items():
        if not isinstance(did, str) or not ID_RE.match(did):
            return validation_failed(f"invalid deployment_id {did!r}")
        if not isinstance(dval, dict):
            return validation_failed(f"deployment {did!r} must be an object")
        required = {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}
        if set(dval.keys()) != required:
            return validation_failed(f"deployment {did!r} has unexpected fields")
        if dval["deployment_id"] != did:
            return validation_failed(f"deployment_id mismatch")
        if not isinstance(dval["team_id"], str) or not ID_RE.match(dval["team_id"]):
            return validation_failed(f"deployment {did!r} invalid team_id")
        crit = dval["criticality"]
        if not isinstance(crit, int) or isinstance(crit, bool) or not (1 <= crit <= 5):
            return validation_failed(f"deployment {did!r} invalid criticality")
        windows = dval["windows"]
        if not isinstance(windows, list) or len(windows) == 0:
            return validation_failed(f"deployment {did!r} windows must be non-empty list")
        seen_w = set()
        for w in windows:
            if not isinstance(w, int) or isinstance(w, bool) or not (0 <= w <= 6):
                return validation_failed(f"deployment {did!r} invalid window value")
            if w in seen_w:
                return validation_failed(f"deployment {did!r} duplicate window")
            seen_w.add(w)
        packages = dval["packages"]
        if not isinstance(packages, dict):
            return validation_failed(f"deployment {did!r} packages must be object")
        for pkg, ver in packages.items():
            if not isinstance(pkg, str) or not PACKAGE_RE.match(pkg):
                return validation_failed(f"deployment {did!r} invalid package name")
            if not isinstance(ver, str) or parse_version(ver) is None:
                return validation_failed(f"deployment {did!r} invalid version for {pkg!r}")
        last_scan = dval["last_scan_day"]
        if last_scan is not None and (not isinstance(last_scan, int) or isinstance(last_scan, bool) or last_scan < 0):
            return validation_failed(f"deployment {did!r} invalid last_scan_day")

    if not isinstance(body.get("releases"), dict):
        return validation_failed("releases must be an object")
    for pkg, vers in body["releases"].items():
        if not isinstance(pkg, str) or not PACKAGE_RE.match(pkg):
            return validation_failed(f"invalid package name {pkg!r} in releases")
        if not isinstance(vers, dict):
            return validation_failed(f"releases[{pkg!r}] must be an object")
        for ver, day in vers.items():
            if not isinstance(ver, str) or parse_version(ver) is None:
                return validation_failed(f"releases[{pkg!r}] invalid version {ver!r}")
            if not isinstance(day, int) or isinstance(day, bool) or day < 0:
                return validation_failed(f"releases[{pkg!r}][{ver!r}] invalid day")

    if not isinstance(body.get("advisories"), dict):
        return validation_failed("advisories must be an object")
    for aid, aval in body["advisories"].items():
        if not isinstance(aid, str) or not ID_RE.match(aid):
            return validation_failed(f"invalid advisory_id {aid!r}")
        if not isinstance(aval, dict):
            return validation_failed(f"advisory {aid!r} must be an object")
        required = {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"}
        if set(aval.keys()) != required:
            return validation_failed(f"advisory {aid!r} has unexpected fields")
        if aval["advisory_id"] != aid:
            return validation_failed(f"advisory_id mismatch")
        if not isinstance(aval["package"], str) or not PACKAGE_RE.match(aval["package"]):
            return validation_failed(f"advisory {aid!r} invalid package")
        ranges = aval["ranges"]
        if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
            return validation_failed(f"advisory {aid!r} ranges must be list of 1-10")
        for r in ranges:
            if not isinstance(r, dict):
                return validation_failed(f"advisory {aid!r} range must be object")
            if set(r.keys()) != {"introduced", "fixed"}:
                return validation_failed(f"advisory {aid!r} range has unexpected fields")
            introduced = r.get("introduced")
            fixed = r.get("fixed")
            if introduced is not None and (not isinstance(introduced, str) or parse_version(introduced) is None):
                return validation_failed(f"advisory {aid!r} invalid introduced version")
            if fixed is not None and (not isinstance(fixed, str) or parse_version(fixed) is None):
                return validation_failed(f"advisory {aid!r} invalid fixed version")
            if introduced is not None and fixed is not None:
                if version_cmp(parse_version(introduced), parse_version(fixed)) >= 0:
                    return validation_failed(f"advisory {aid!r} introduced must be older than fixed")
        severity = aval["severity"]
        if not isinstance(severity, int) or isinstance(severity, bool) or not (0 <= severity <= 100):
            return validation_failed(f"advisory {aid!r} invalid severity")
        likelihood = aval["likelihood"]
        if not isinstance(likelihood, int) or isinstance(likelihood, bool) or not (0 <= likelihood <= 1000):
            return validation_failed(f"advisory {aid!r} invalid likelihood")
        pub_day = aval["published_day"]
        if not isinstance(pub_day, int) or isinstance(pub_day, bool) or pub_day < 0:
            return validation_failed(f"advisory {aid!r} invalid published_day")
        expl_day = aval["exploited_day"]
        if expl_day is not None and (not isinstance(expl_day, int) or isinstance(expl_day, bool) or expl_day < 0):
            return validation_failed(f"advisory {aid!r} invalid exploited_day")

    if not isinstance(body.get("exposures"), dict):
        return validation_failed("exposures must be an object")
    for key, eval in body["exposures"].items():
        if not isinstance(key, str) or "/" not in key:
            return validation_failed(f"invalid exposure key {key!r}")
        did, aid = key.split("/", 1)
        if not ID_RE.match(did) or not ID_RE.match(aid):
            return validation_failed(f"exposure key {key!r} invalid ids")
        if not isinstance(eval, dict):
            return validation_failed(f"exposure {key!r} must be an object")
        required = {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "exploited", "closed_day"}
        if set(eval.keys()) != required:
            return validation_failed(f"exposure {key!r} has unexpected fields")
        if eval["deployment_id"] != did or eval["advisory_id"] != aid:
            return validation_failed(f"exposure {key!r} id mismatch")
        if not isinstance(eval["package"], str) or not PACKAGE_RE.match(eval["package"]):
            return validation_failed(f"exposure {key!r} invalid package")
        if not isinstance(eval["version"], str) or parse_version(eval["version"]) is None:
            return validation_failed(f"exposure {key!r} invalid version")
        for f in ("opened_day", "fix_by"):
            if not isinstance(eval[f], int) or isinstance(eval[f], bool) or eval[f] < 0:
                return validation_failed(f"exposure {key!r} invalid {f}")
        if not isinstance(eval["exploited"], bool):
            return validation_failed(f"exposure {key!r} exploited must be bool")
        closed = eval["closed_day"]
        if closed is not None and (not isinstance(closed, int) or isinstance(closed, bool) or closed < 0):
            return validation_failed(f"exposure {key!r} invalid closed_day")

    if not isinstance(body.get("plans"), dict):
        return validation_failed("plans must be an object")
    for k, pval in body["plans"].items():
        try:
            day = int(k)
        except Exception:
            return validation_failed(f"invalid plan day key {k!r}")
        if day < 0:
            return validation_failed(f"plan day must be >= 0")
        if not isinstance(pval, dict):
            return validation_failed(f"plan {day} must be an object")
        required = {"day", "slots", "upgrades"}
        if set(pval.keys()) != required:
            return validation_failed(f"plan {day} has unexpected fields")
        if not isinstance(pval["day"], int) or pval["day"] != day:
            return validation_failed(f"plan {day} day mismatch")
        slots = pval["slots"]
        if not isinstance(slots, int) or isinstance(slots, bool) or not (0 <= slots <= 1000):
            return validation_failed(f"plan {day} invalid slots")
        upgrades = pval["upgrades"]
        if not isinstance(upgrades, list):
            return validation_failed(f"plan {day} upgrades must be list")
        for u in upgrades:
            if not isinstance(u, dict):
                return validation_failed(f"plan {day} upgrade must be object")
            if set(u.keys()) != {"deployment_id", "package", "version"}:
                return validation_failed(f"plan {day} upgrade has unexpected fields")
            if not isinstance(u["deployment_id"], str) or not ID_RE.match(u["deployment_id"]):
                return validation_failed(f"plan {day} upgrade invalid deployment_id")
            if not isinstance(u["package"], str) or not PACKAGE_RE.match(u["package"]):
                return validation_failed(f"plan {day} upgrade invalid package")
            if not isinstance(u["version"], str) or parse_version(u["version"]) is None:
                return validation_failed(f"plan {day} upgrade invalid version")

    if not isinstance(body.get("tokens"), dict):
        return validation_failed("tokens must be an object")
    all_tokens = set()
    for tok, tval in body["tokens"].items():
        if not isinstance(tok, str) or not tok:
            return validation_failed("token must be non-empty string")
        if tok in all_tokens:
            return validation_failed("duplicate token in import")
        all_tokens.add(tok)
        if not isinstance(tval, dict):
            return validation_failed("token info must be object")
        if set(tval.keys()) != {"type", "team_id"}:
            return validation_failed("token info has unexpected fields")
        typ = tval["type"]
        if typ not in ("team", "feed", "scanner", "ops"):
            return validation_failed(f"invalid token type {typ!r}")
        team_id = tval["team_id"]
        if typ == "team":
            if not isinstance(team_id, str) or not ID_RE.match(team_id):
                return validation_failed("team token must have valid team_id")
            if team_id not in body["teams"]:
                return validation_failed(f"team token references unknown team {team_id!r}")
        else:
            if team_id is not None:
                return validation_failed("non-team token must have null team_id")

    if not isinstance(body.get("idempotency"), dict):
        return validation_failed("idempotency must be an object")
    for caller, keys in body["idempotency"].items():
        if not isinstance(caller, str):
            return validation_failed("idempotency caller must be string")
        if not isinstance(keys, dict):
            return validation_failed("idempotency keys must be object")
        for key, rec in keys.items():
            if not isinstance(key, str) or not (1 <= len(key) <= 200):
                return validation_failed("invalid idempotency key")
            if not isinstance(rec, dict):
                return validation_failed("idempotency record must be object")
            if set(rec.keys()) != {"path", "body_hash", "status", "body"}:
                return validation_failed("idempotency record has unexpected fields")
            if not isinstance(rec["path"], str):
                return validation_failed("idempotency record path must be string")
            if not isinstance(rec["body_hash"], str):
                return validation_failed("idempotency record body_hash must be string")
            if not isinstance(rec["status"], int):
                return validation_failed("idempotency record status must be int")
            if not isinstance(rec["body"], dict):
                return validation_failed("idempotency record body must be object")

    if not isinstance(body.get("held_tokens"), list):
        return validation_failed("held_tokens must be a list")
    for t in body["held_tokens"]:
        if not isinstance(t, str) or not t:
            return validation_failed("held_token must be non-empty string")

    if not isinstance(body.get("highest_accepted_day", 0), int) or body.get("highest_accepted_day", 0) < 0:
        return validation_failed("highest_accepted_day must be non-negative int")

    for attr in ("feed_token", "scanner_token", "ops_token"):
        val = body.get(attr)
        if val is not None and (not isinstance(val, str) or not val):
            return validation_failed(f"{attr} must be non-empty string or null")

    # All checks passed - now swap state
    try:
        new_state = State.from_dict(body)
    except Exception:
        return validation_failed("invalid import document")

    global STATE
    STATE = new_state
    save_state()

    return Response(status_code=204)


# ---------------------------------------------------------------------------
# GET /_test/export
# ---------------------------------------------------------------------------

@app.get("/_test/export")
async def test_export():
    return JSONResponse(content=STATE.to_dict())


# ---------------------------------------------------------------------------
# POST /tokens (ops)
# ---------------------------------------------------------------------------

@app.post("/tokens")
async def post_tokens(request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"ops"})

    body = await read_body(request)

    # Body: {"role": "feed"|"scanner", "token": ..., "day": ...} for feed/scanner,
    # or {"team_id": ..., "token": ..., "day": ...} for a team.
    has_role = "role" in body
    has_team_id = "team_id" in body

    if has_role and has_team_id:
        return validation_failed("body must contain exactly one of role or team_id")
    if not has_role and not has_team_id:
        return validation_failed("body must contain exactly one of role or team_id")

    if has_role:
        role_val = body.get("role")
        if not isinstance(role_val, str) or role_val not in ("feed", "scanner"):
            return validation_failed("role must be feed or scanner")
        for k in body:
            if k not in {"role", "token", "day"}:
                return validation_failed(f"unknown field {k!r} in body")
        ct = role_val
        team_id_val = None
    else:
        # team_id format validation (an id in the body)
        team_id_val = require_id(body.get("team_id"), "team_id")
        for k in body:
            if k not in {"team_id", "token", "day"}:
                return validation_failed(f"unknown field {k!r} in body")
        ct = "team"

    day = require_day(body.get("day"), "day")

    new_token = body.get("token")
    if not isinstance(new_token, str) or not new_token:
        return validation_failed("token must be a non-empty string")

    # Idempotency check — body validation first per spec §4 order
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("ops", key, "/tokens", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        # unknown team 404 — after stale_time per spec §4 order
        if ct == "team" and team_id_val not in STATE.teams:
            raise _http(404, "not_found", f"unknown team {team_id_val}")

        # token_taken check: the new token must not be one currently held or ever held
        if new_token in STATE.tokens or new_token in STATE.held_tokens:
            raise _http(409, "token_taken", f"token {new_token} is already held")

        # Remove the old token of this caller, then install the new one.
        if ct == "team":
            for t, info in list(STATE.tokens.items()):
                if info.get("type") == "team" and info.get("team_id") == team_id_val:
                    STATE.held_tokens.add(t)
                    del STATE.tokens[t]
        else:
            for t, info in list(STATE.tokens.items()):
                if info.get("type") == ct:
                    STATE.held_tokens.add(t)
                    del STATE.tokens[t]
            if ct == "feed":
                STATE.feed_token = new_token
            elif ct == "scanner":
                STATE.scanner_token = new_token

        STATE.tokens[new_token] = {"type": ct, "team_id": team_id_val if ct == "team" else None}

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("ops", key, "/tokens", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    resp_body = {"token": {"team_id": team_id_val, "day": day}}
    idem_record("ops", key, "/tokens", body, 200, resp_body)
    save_state()
    return JSONResponse(status_code=200, content=resp_body)


# ---------------------------------------------------------------------------
# POST /releases (feed)
# ---------------------------------------------------------------------------

@app.post("/releases")
async def post_releases(request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"feed"})

    body = await read_body(request)

    # Body validation first per spec §4 order
    # Check no extra fields before idempotency
    allowed = {"package", "version", "day"}
    for k in body:
        if k not in allowed:
            return validation_failed(f"unknown field {k!r} in body")

    day = require_day(body.get("day"), "day")

    # require_package/require_version before idempotency and stale_time
    package = require_package(body.get("package"), "package")
    version = require_version(body.get("version"), "version")

    # Idempotency check — after body validation per spec §4
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("feed", key, "/releases", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        rels = STATE.releases.setdefault(package, {})
        if version in rels:
            raise _http(409, "already_released", f"{package} {version} already released")

        rels[version] = day

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("feed", key, "/releases", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    resp_body = {"release": {"package": package, "version": version, "day": day}}
    idem_record("feed", key, "/releases", body, 201, resp_body)
    save_state()
    return JSONResponse(status_code=201, content=resp_body)


# ---------------------------------------------------------------------------
# POST /advisories (feed)
# ---------------------------------------------------------------------------

@app.post("/advisories")
async def post_advisories(request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"feed"})

    body = await read_body(request)

    # Body validation first per spec §4 (all body validation BEFORE idempotency)
    allowed = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
    for k in body:
        if k not in allowed:
            return validation_failed(f"unknown field {k!r} in body")

    day = require_day(body.get("day"), "day")

    advisory_id = require_id(body.get("advisory_id"), "advisory_id")

    package = require_package(body.get("package"), "package")

    ranges = body.get("ranges")
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        return validation_failed("ranges must be a list of 1-10 ranges")
    for r in ranges:
        if not isinstance(r, dict):
            return validation_failed("each range must be an object")
        no_extra_fields(r, {"introduced", "fixed"}, "range")
        introduced = r.get("introduced")
        fixed = r.get("fixed")
        if introduced is not None and not isinstance(introduced, str):
            return validation_failed("introduced must be a version string or null")
        if fixed is not None and not isinstance(fixed, str):
            return validation_failed("fixed must be a version string or null")
        if introduced is not None and parse_version(introduced) is None:
            return validation_failed("introduced must be a valid version")
        if fixed is not None and parse_version(fixed) is None:
            return validation_failed("fixed must be a valid version")
        if introduced is not None and fixed is not None:
            if version_cmp(parse_version(introduced), parse_version(fixed)) >= 0:
                return validation_failed("introduced must be older than fixed")

    severity = body.get("severity")
    if not isinstance(severity, int) or isinstance(severity, bool) or not (0 <= severity <= 100):
        return validation_failed("severity must be an integer 0-100")

    likelihood = body.get("likelihood")
    if not isinstance(likelihood, int) or isinstance(likelihood, bool) or not (0 <= likelihood <= 1000):
        return validation_failed("likelihood must be an integer 0-1000")

    # Idempotency check — after body validation per spec §4
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("feed", key, "/advisories", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        if advisory_id in STATE.advisories:
            raise _http(409, "already_exists", f"advisory {advisory_id} already exists")

        STATE.advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
        }

        # Check existing deployments for exposures
        for dep_id, dep in STATE.deployments.items():
            pkg = dep.get("packages", {}).get(package)
            if pkg is not None:
                for r in ranges:
                    if version_in_range(pkg, r):
                        open_exposure(dep_id, advisory_id, package, pkg, day)
                        break

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("feed", key, "/advisories", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    adv = STATE.advisories[advisory_id]
    resp_body = {"advisory": {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": adv["ranges"],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }}
    idem_record("feed", key, "/advisories", body, 201, resp_body)
    save_state()
    return JSONResponse(status_code=201, content=resp_body)


# ---------------------------------------------------------------------------
# POST /advisories/{advisory_id}/exploited (feed)
# ---------------------------------------------------------------------------

@app.post("/advisories/{advisory_id}/exploited")
async def post_advisory_exploited(advisory_id: str, request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"feed"})

    require_id(advisory_id, "advisory_id")
    if advisory_id not in STATE.advisories:
        raise _http(404, "not_found", f"unknown advisory {advisory_id}")

    body = await read_body(request)

    # Body validation first per spec §4
    allowed = {"day"}
    for k in body:
        if k not in allowed:
            return validation_failed(f"unknown field {k!r} in body")

    day = require_day(body.get("day"), "day")

    # Idempotency check — after body validation per spec §4
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("feed", key, f"/advisories/{advisory_id}/exploited", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        adv = STATE.advisories[advisory_id]
        if adv.get("exploited_day") is not None:
            raise _http(409, "already_exploited", f"advisory {advisory_id} already flagged exploited")

        adv["exploited_day"] = day
        mark_exploited(advisory_id)

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("feed", key, f"/advisories/{advisory_id}/exploited", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    resp_body = {"advisory": {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": adv["ranges"],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }}
    idem_record("feed", key, f"/advisories/{advisory_id}/exploited", body, 200, resp_body)
    save_state()
    return JSONResponse(status_code=200, content=resp_body)


# ---------------------------------------------------------------------------
# GET /advisories/{advisory_id} (ops)
# ---------------------------------------------------------------------------

@app.get("/advisories/{advisory_id}")
async def get_advisory(advisory_id: str, request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"ops"})

    require_id(advisory_id, "advisory_id")
    if advisory_id not in STATE.advisories:
        raise _http(404, "not_found", f"unknown advisory {advisory_id}")

    adv = STATE.advisories[advisory_id]
    return JSONResponse(content={"advisory": {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": adv["ranges"],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv["exploited_day"],
    }})


# ---------------------------------------------------------------------------
# POST /deployments/{deployment_id}/scans (scanner)
# ---------------------------------------------------------------------------

@app.post("/deployments/{deployment_id}/scans")
async def post_scan(deployment_id: str, request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"scanner"})

    require_id(deployment_id, "deployment_id")
    if deployment_id not in STATE.deployments:
        raise _http(404, "not_found", f"unknown deployment {deployment_id}")

    body = await read_body(request)

    # Body validation first per spec §4
    allowed = {"day", "packages"}
    for k in body:
        if k not in allowed:
            return validation_failed(f"unknown field {k!r} in body")

    day = require_day(body.get("day"), "day")

    # First pass: validate every package entry's shape, fields, format and duplicates.
    packages_in = body.get("packages")
    if not isinstance(packages_in, list):
        return validation_failed("packages must be a list")

    new_packages: dict[str, str] = {}
    seen_pkg: set[str] = set()
    for p in packages_in:
        if not isinstance(p, dict):
            return validation_failed("each package entry must be an object")
        p_allowed = {"package", "version"}
        for k in p:
            if k not in p_allowed:
                return validation_failed(f"unknown field {k!r} in package entry")
        pkg = require_package(p.get("package"), "package")
        ver = require_version(p.get("version"), "version")
        if pkg in seen_pkg:
            return validation_failed(f"package {pkg} listed twice")
        seen_pkg.add(pkg)
        new_packages[pkg] = ver

    # Idempotency check — after body validation per spec §4
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("scanner", key, f"/deployments/{deployment_id}/scans", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        # Second pass: after stale_time, verify each (package, version) is a released version.
        for pkg, ver in new_packages.items():
            rels = STATE.releases.get(pkg, {})
            if ver not in rels:
                raise _http(409, "unknown_release", f"{pkg} {ver} has not been released")

        dep = STATE.deployments[deployment_id]
        old_packages = dict(dep.get("packages", {}))
        dep["packages"] = new_packages
        dep["last_scan_day"] = day

        recompute_exposures_for_deployment(deployment_id, day)

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("scanner", key, f"/deployments/{deployment_id}/scans", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    resp_body = {"deployment": {
        "deployment_id": deployment_id,
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": dep["windows"],
        "packages": [{"package": k, "version": new_packages[k]} for k in sorted(new_packages)],
        "last_scan_day": dep["last_scan_day"],
    }}
    idem_record("scanner", key, f"/deployments/{deployment_id}/scans", body, 200, resp_body)
    save_state()
    return JSONResponse(status_code=200, content=resp_body)


# ---------------------------------------------------------------------------
# GET /deployments/{deployment_id} (team/ops)
# ---------------------------------------------------------------------------

@app.get("/deployments/{deployment_id}")
async def get_deployment(deployment_id: str, request: Request):
    auth = request.headers.get("authorization")
    caller_type, team_id = resolve_caller(auth)

    # Per §4: token → perms (403) → ids in path (404)
    if caller_type not in ("team", "ops"):
        raise _http(403, "forbidden", f"{caller_type} may not read deployments")

    require_id(deployment_id, "deployment_id")
    dep = STATE.deployments.get(deployment_id)
    if dep is None:
        raise _http(404, "not_found", f"unknown deployment {deployment_id}")

    if caller_type == "team":
        check_can(caller_type, {"team"})
        if dep["team_id"] != team_id:
            raise _http(404, "not_found", f"unknown deployment {deployment_id}")
    elif caller_type == "ops":
        check_can(caller_type, {"ops"})

    return JSONResponse(content={"deployment": {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": dep["windows"],
        "packages": [{"package": k, "version": dep["packages"][k]} for k in sorted(dep.get("packages", {}))],
        "last_scan_day": dep.get("last_scan_day"),
    } })


# ---------------------------------------------------------------------------
# POST /deployments/{deployment_id}/changes (ops)
# ---------------------------------------------------------------------------

@app.post("/deployments/{deployment_id}/changes")
async def post_changes(deployment_id: str, request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"ops"})

    require_id(deployment_id, "deployment_id")
    dep = STATE.deployments.get(deployment_id)
    if dep is None:
        raise _http(404, "not_found", f"unknown deployment {deployment_id}")

    body = await read_body(request)

    # Body validation first per spec §4
    allowed = {"day", "criticality", "windows"}
    for k in body:
        if k not in allowed:
            return validation_failed(f"unknown field {k!r} in body")

    day = require_day(body.get("day"), "day")

    # Value validation (and "at least one of criticality/windows") per spec §4,
    # before idempotency; applying the values stays last.
    has_criticality = "criticality" in body
    has_windows = "windows" in body
    if not has_criticality and not has_windows:
        return validation_failed("change must carry at least one of criticality and windows")

    crit = None
    if has_criticality:
        crit = body.get("criticality")
        if not isinstance(crit, int) or isinstance(crit, bool) or not (1 <= crit <= 5):
            return validation_failed("criticality must be an integer 1-5")

    windows = None
    if has_windows:
        windows = body.get("windows")
        if not isinstance(windows, list) or len(windows) == 0:
            return validation_failed("windows must be a non-empty list")
        seen_w: set[int] = set()
        for w in windows:
            if not isinstance(w, int) or isinstance(w, bool) or not (0 <= w <= 6):
                return validation_failed("window values must be integers 0-6")
            if w in seen_w:
                return validation_failed("duplicate window value")
            seen_w.add(w)

    # Idempotency check — after body validation per spec §4
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("ops", key, f"/deployments/{deployment_id}/changes", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        if has_criticality:
            dep["criticality"] = crit
        if has_windows:
            dep["windows"] = list(windows)

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("ops", key, f"/deployments/{deployment_id}/changes", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    resp_body = {"deployment": {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": dep["windows"],
        "packages": [{"package": k, "version": dep["packages"][k]} for k in sorted(dep.get("packages", {}))],
        "last_scan_day": dep.get("last_scan_day"),
    }}
    idem_record("ops", key, f"/deployments/{deployment_id}/changes", body, 200, resp_body)
    save_state()
    return JSONResponse(status_code=200, content=resp_body)


# ---------------------------------------------------------------------------
# GET /exposures (team/ops)
# ---------------------------------------------------------------------------

@app.get("/exposures")
async def get_exposures(request: Request):
    auth = request.headers.get("authorization")
    caller_type, team_id = resolve_caller(auth)

    if caller_type == "team":
        check_can(caller_type, {"team"})
    elif caller_type == "ops":
        check_can(caller_type, {"ops"})
    else:
        raise _http(403, "forbidden", f"{caller_type} may not read exposures")

    deployment_id = request.query_params.get("deployment_id")
    limit_param = request.query_params.get("limit", str(DEFAULT_LIMIT))
    after_param = request.query_params.get("after")

    # validate all query param formats first (§4 order: body before state)
    if deployment_id is not None:
        require_id(deployment_id, "deployment_id")

    if not re.match(r"^\d+$", limit_param):
        raise _http(422, "validation_failed", "limit must be an integer")
    limit = int(limit_param)
    if not (VALID_LIMIT_RANGE[0] <= limit <= VALID_LIMIT_RANGE[1]):
        raise _http(422, "validation_failed",
                     f"limit must be between {VALID_LIMIT_RANGE[0]} and {VALID_LIMIT_RANGE[1]}")

    after_dep = None
    after_adv = None
    if after_param is not None:
        parts = after_param.split("/")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise _http(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
        if not ID_RE.match(parts[0]) or not ID_RE.match(parts[1]):
            raise _http(422, "validation_failed", "after must contain valid ids")
        after_dep = parts[0]
        after_adv = parts[1]

    # now resolve deployment_id against state (404 for unknown / other team)
    if deployment_id is not None:
        dep = STATE.deployments.get(deployment_id)
        if dep is None:
            raise _http(404, "not_found", f"unknown deployment {deployment_id}")
        if caller_type == "team" and dep["team_id"] != team_id:
            raise _http(404, "not_found", f"unknown deployment {deployment_id}")

    # collect open exposures
    open_exps: list[dict] = []
    for key, exp in STATE.exposures.items():
        if exp.get("closed_day") is not None:
            continue
        dep_id, adv_id = key.split("/", 1)
        if deployment_id is not None and dep_id != deployment_id:
            continue
        if caller_type == "team":
            dep = STATE.deployments.get(dep_id)
            if dep is None or dep["team_id"] != team_id:
                continue
        open_exps.append(exp)

    # sort by deployment_id then advisory_id
    open_exps.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))

    # apply after (strict sort-after tuple comparison)
    if after_dep is not None:
        after_tuple = (after_dep, after_adv)
        open_exps = [e for e in open_exps
                     if (e["deployment_id"], e["advisory_id"]) > after_tuple]

    # apply limit
    has_more = len(open_exps) > limit
    open_exps = open_exps[:limit]

    result = []
    for e in open_exps:
        result.append({
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "package": e["package"],
            "version": e["version"],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "exploited": e["exploited"],
            "overdue": STATE.highest_accepted_day > e["fix_by"],
        })

    return JSONResponse(content={"exposures": result, "has_more": has_more})


# ---------------------------------------------------------------------------
# POST /plans (ops)
# ---------------------------------------------------------------------------

@app.post("/plans")
async def post_plans(request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"ops"})

    body = await read_body(request)

    # Body validation first per spec §4
    allowed = {"day", "slots"}
    for k in body:
        if k not in allowed:
            return validation_failed(f"unknown field {k!r} in body")

    day = require_day(body.get("day"), "day")
    slots = body.get("slots")
    if not isinstance(slots, int) or isinstance(slots, bool) or not (0 <= slots <= 1000):
        return validation_failed("slots must be an integer 0-1000")

    # Idempotency check — after body validation per spec §4
    key = idem_key_from_header(request.headers.get("idempotency-key"))
    cached = idem_check("ops", key, "/plans", body)
    if cached is not None:
        return JSONResponse(status_code=cached["status"], content=cached["body"])

    try:
        # stale_time
        if day < STATE.highest_accepted_day:
            raise _http(409, "stale_time", f"day {day} is before highest accepted day {STATE.highest_accepted_day}")

        # one plan per day
        if day in STATE.plans:
            raise _http(409, "already_planned", f"plan for day {day} already exists")

        upgrades = generate_plan(day, slots)

        STATE.plans[day] = {
            "day": day,
            "slots": slots,
            "upgrades": upgrades,
        }

        STATE.highest_accepted_day = max(STATE.highest_accepted_day, day)
    except _HTTPError as e:
        idem_record("ops", key, "/plans", body, e.status, {"error": {"code": e.code, "message": e.message}})
        save_state()
        raise

    resp_body = {"plan": {
        "day": day,
        "slots": slots,
        "upgrades": upgrades,
    }}
    idem_record("ops", key, "/plans", body, 201, resp_body)
    save_state()
    return JSONResponse(status_code=201, content=resp_body)


# ---------------------------------------------------------------------------
# GET /summary (ops)
# ---------------------------------------------------------------------------

@app.get("/summary")
async def get_summary(request: Request):
    auth = request.headers.get("authorization")
    caller_type, _ = resolve_caller(auth)
    check_can(caller_type, {"ops"})

    day = STATE.highest_accepted_day

    open_exposures = 0
    overdue = 0
    exploited_open = 0
    risk = 0

    for key, exp in STATE.exposures.items():
        if exp.get("closed_day") is not None:
            continue
        open_exposures += 1
        if day > exp["fix_by"]:
            overdue += 1
        if exp.get("exploited"):
            exploited_open += 1
        risk += exposure_weight(exp, day)

    return JSONResponse(content={
        "day": day,
        "open_exposures": open_exposures,
        "overdue": overdue,
        "exploited_open": exploited_open,
        "risk": risk,
    })


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")