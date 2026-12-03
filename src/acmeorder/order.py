"""ACME order lifecycle: pending, ready, processing, valid.

An account names one or more DNS identifiers.  Creating an order builds one
authorization per identifier, each offering an http-01 and a dns-01 challenge
with a derived token.  Answering every authorization moves the order to ready;
only then may it be finalized, and finalizing produces the certificate identity.
A wildcard identifier may only be answered over dns-01.  The staged pipeline
walks parse, shape, create, authorize, issue and settle, and a refusal leaves no
certificate behind.
"""

from __future__ import annotations

import base64
import hashlib

ERROR = "invalid acme order"

STAGES = ["parse", "shape", "create", "authorize", "issue", "settle"]

MODES = {
    "default": {"max_identifiers": 10, "expiry": 3600},
    "strict": {"max_identifiers": 3, "expiry": 600},
}
DEFAULT_MODE = "default"
STATUSES = ("pending", "ready", "processing", "valid", "invalid")
CHALLENGES = ("http-01", "dns-01")


def limits(mode=DEFAULT_MODE):
    """Return the caps that an order in this mode must obey."""
    if mode not in MODES:
        raise ValueError(ERROR)
    entry = MODES[mode]
    return {
        "mode": mode,
        "max_identifiers": entry["max_identifiers"],
        "expiry": entry["expiry"],
    }


def parse_identifier(value):
    """Read one identifier such as dns:www.example.com."""
    text = str(value).strip()
    if not text.startswith("dns:"):
        raise ValueError(ERROR)
    name = text[4:].strip().lower()
    if not name or len(name) > 253 or name.endswith(".") or ".." in name:
        raise ValueError(ERROR)
    labels = name.split(".")
    if len(labels) < 2:
        raise ValueError(ERROR)
    for index, label in enumerate(labels):
        if label == "*":
            # A wildcard may only occupy the left-most label.
            if index != 0:
                raise ValueError(ERROR)
            continue
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if not label.isascii() or label.startswith("-") or label.endswith("-"):
            raise ValueError(ERROR)
        if not all(item.isalnum() or item == "-" for item in label):
            raise ValueError(ERROR)
    return {"type": "dns", "value": name}


def create_order(store, account_id, identifiers, now, mode=DEFAULT_MODE):
    """Create a pending order with one authorization per identifier."""
    caps = limits(mode)
    if account_id not in store["accounts"]:
        raise KeyError(account_id)
    parsed = []
    seen = set()
    for item in identifiers:
        record = parse_identifier(item)
        # Canonical form is lowercase, so case-different duplicates merge.
        if record["value"] in seen:
            continue
        seen.add(record["value"])
        parsed.append(record["value"])
    if not 1 <= len(parsed) <= caps["max_identifiers"]:
        raise ValueError(ERROR)
    raw = "%s|%s|%d" % (account_id, ",".join(parsed), int(now))
    order_id = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]
    order = {
        "id": order_id,
        "account_id": account_id,
        "status": "pending",
        "created": int(now),
        "expires": int(now) + caps["expiry"],
        "identifiers": parsed,
        "authorizations": {},
        "certificate": None,
        "mode": mode,
    }
    for name in parsed:
        authz_id = hashlib.sha256((order_id + "|" + name).encode("utf-8")).hexdigest()[:16]
        order["authorizations"][authz_id] = {
            "identifier": name,
            "status": "pending",
            "challenges": {kind: {"type": kind, "status": "pending"} for kind in CHALLENGES},
        }
    store["orders"][order_id] = order
    return order


def challenge_token(order_id, authz_id, challenge_type):
    """A reproducible token for one challenge of one authorization.

    The token is derived from the order id, the authorization id and the
    challenge type together, so the same triple always yields the same
    32-character readable token while different challenge types differ.
    """
    material = "%s|%s|%s" % (order_id, authz_id, challenge_type)
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")[:32]


def answer_challenge(store, order_id, authz_id, challenge_type, now):
    """Mark one challenge valid; a repeated answer changes nothing."""
    order = store["orders"].get(order_id)
    if order is None:
        raise KeyError(order_id)
    # The expiry instant itself is still answerable; only one second later.
    if int(now) > order["expires"]:
        raise ValueError(ERROR)
    if order["status"] == "invalid":
        raise ValueError(ERROR)
    authz = order["authorizations"].get(authz_id)
    if authz is None:
        raise KeyError(authz_id)
    challenge = authz["challenges"].get(challenge_type)
    if challenge is None:
        raise ValueError(ERROR)
    # Wildcard names can only be proven through the dns-01 challenge.
    if authz["identifier"].startswith("*.") and challenge_type != "dns-01":
        raise ValueError(ERROR)
    if challenge["status"] == "valid":
        # Already passed: report the same state without touching anything.
        return {"state": "valid", "order_status": order["status"]}
    challenge["status"] = "valid"
    authz["status"] = "valid"
    # The order becomes ready only at the instant every authorization passes.
    if order["status"] == "pending" and all(
        item["status"] == "valid" for item in order["authorizations"].values()
    ):
        order["status"] = "ready"
    return {"state": "valid", "order_status": order["status"]}


def finalize_order(store, order_id, certificate_key, now):
    """Turn a ready order into a valid one carrying a certificate identity."""
    order = store["orders"].get(order_id)
    if order is None:
        raise KeyError(order_id)
    if order["status"] == "valid":
        return {"state": "already_valid", "certificate": order["certificate"]}
    if order["status"] != "ready":
        raise ValueError(ERROR)
    if int(now) > order["expires"]:
        raise ValueError(ERROR)
    material = "%s|%s" % (order_id, str(certificate_key))
    order["status"] = "valid"
    order["certificate"] = "cert-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    return {"state": "valid", "certificate": order["certificate"]}


def order_view(store, order_id):
    """Snapshot of one order."""
    order = store["orders"].get(order_id)
    if order is None:
        raise KeyError(order_id)
    return {
        "id": order["id"],
        "status": order["status"],
        "identifiers": list(order["identifiers"]),
        "expires": order["expires"],
        "certificate": order["certificate"],
        "authorizations": [
            {"id": key, "identifier": value["identifier"], "status": value["status"]}
            for key, value in sorted(order["authorizations"].items())
        ],
    }


def _refuse(result, attempted, reason):
    result["reason"] = reason
    # The stage record stops at the stage that refused.
    result["stages"] = list(attempted)
    result["certificate"] = None
    return result


def run_order(store, account_id, identifiers, answers, certificate_key, now, mode=DEFAULT_MODE):
    """Run the staged order flow and report the first stage that refuses."""
    caps = limits(mode)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "certificate": None,
        "order_id": None,
        "status": None,
        "mode": mode,
    }
    attempted = ["parse"]
    try:
        parsed = [parse_identifier(item)["value"] for item in identifiers]
    except (TypeError, ValueError):
        return _refuse(result, attempted, "malformed_identifier")
    result["stage"] = "shape"
    attempted.append("shape")
    unique = []
    for item in parsed:
        if item not in unique:
            unique.append(item)
    if not 1 <= len(unique) <= caps["max_identifiers"]:
        return _refuse(result, attempted, "identifier_count")
    result["stage"] = "create"
    attempted.append("create")
    try:
        order = create_order(store, account_id, ["dns:" + item for item in unique], now, mode=mode)
    except KeyError:
        return _refuse(result, attempted, "unknown_account")
    except ValueError:
        return _refuse(result, attempted, "malformed_identifier")
    result["order_id"] = order["id"]
    result["stage"] = "authorize"
    attempted.append("authorize")
    given = answers if isinstance(answers, dict) else {}
    for authz_id, authz in sorted(order["authorizations"].items()):
        kind = given.get(authz_id)
        if kind is None:
            return _refuse(result, attempted, "unauthorized")
        if authz["identifier"].startswith("*.") and kind != "dns-01":
            return _refuse(result, attempted, "wildcard_requires_dns01")
        try:
            answer_challenge(store, order["id"], authz_id, kind, now)
        except (KeyError, ValueError):
            return _refuse(result, attempted, "unauthorized")
    if order["status"] != "ready":
        return _refuse(result, attempted, "not_ready")
    result["stage"] = "issue"
    attempted.append("issue")
    try:
        issued = finalize_order(store, order["id"], certificate_key, now)
    except (KeyError, ValueError):
        return _refuse(result, attempted, "issue_refused")
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="valid",
        stage="settle",
        reason="",
        stages=list(attempted),
        certificate=issued["certificate"],
        status=order["status"],
    )
    return result
