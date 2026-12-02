"""Public smoke tests for the ACME order lifecycle."""

from __future__ import annotations

import pytest

from acmeorder import (
    answer_challenge,
    challenge_token,
    create_order,
    finalize_order,
    limits,
    order_view,
    parse_identifier,
    run_order,
)

NOW = 5000


def store():
    return {"accounts": {"acct-1": {"key": "k1"}}, "orders": {}}


def answers_for(order, kind="http-01"):
    return {key: kind for key in order["authorizations"]}


def test_limits_follow_the_mode() -> None:
    default = limits()
    assert default["mode"] == "default"
    assert (default["max_identifiers"], default["expiry"]) == (10, 3600)
    strict = limits("strict")
    assert (strict["max_identifiers"], strict["expiry"]) == (3, 600)
    with pytest.raises(ValueError):
        limits("bulk")


def test_identifiers_parse_canonically() -> None:
    assert parse_identifier("dns:WWW.Example.COM") == {"type": "dns", "value": "www.example.com"}
    assert parse_identifier(" dns:www.example.com ")["value"] == "www.example.com"
    assert parse_identifier("dns:*.example.com")["value"] == "*.example.com"
    for broken in (
        "http:www.example.com",
        "dns:www.*.example.com",
        "dns:*.example.com.",
        "dns:-bad.example.com",
        "dns:bad-.example.com",
        "dns:example",
        "dns:",
        "dns:www..example.com",
    ):
        with pytest.raises(ValueError):
            parse_identifier(broken)


def test_create_and_answer_move_pending_to_ready() -> None:
    cache = store()
    order = create_order(cache, "acct-1", ["dns:a.example.com", "dns:b.example.com"], NOW)
    assert order["status"] == "pending"
    assert len(order["authorizations"]) == 2
    ids = sorted(order["authorizations"])
    first = order["authorizations"][ids[0]]
    second = order["authorizations"][ids[1]]
    assert set(first["challenges"]) == {"http-01", "dns-01"}
    token_one = challenge_token(order["id"], ids[0], "http-01")
    token_two = challenge_token(order["id"], ids[0], "dns-01")
    assert token_one != token_two
    assert len(token_one) == 32
    answered = answer_challenge(cache, order["id"], ids[0], "http-01", NOW + 1)
    assert answered["state"] == "valid"
    assert answered["order_status"] == "pending"
    ready = answer_challenge(cache, order["id"], ids[1], "dns-01", NOW + 2)
    assert ready["order_status"] == "ready"
    assert order["status"] == "ready"
    assert order_view(cache, order["id"])["status"] == "ready"
    assert [item["status"] for item in order_view(cache, order["id"])["authorizations"]] == [
        "valid",
        "valid",
    ]


def test_finalize_requires_ready_and_yields_a_certificate() -> None:
    cache = store()
    order = create_order(cache, "acct-1", ["dns:a.example.com"], NOW)
    with pytest.raises(ValueError):
        finalize_order(cache, order["id"], "key-1", NOW)
    for key in order["authorizations"]:
        answer_challenge(cache, order["id"], key, "dns-01", NOW + 1)
    issued = finalize_order(cache, order["id"], "key-1", NOW + 2)
    assert issued["state"] == "valid"
    assert issued["certificate"].startswith("cert-")
    assert order["status"] == "valid"
    assert order_view(cache, order["id"])["certificate"] == issued["certificate"]
    again = finalize_order(cache, order["id"], "key-1", NOW + 3)
    assert again["state"] == "already_valid"
    assert again["certificate"] == issued["certificate"]
    with pytest.raises(ValueError):
        answer_challenge(cache, order["id"], sorted(order["authorizations"])[0], "http-01", NOW + order["expires"] + 1)


def test_pipeline_runs_every_stage_and_refuses_cleanly() -> None:
    cache = store()
    preview = create_order(store(), "acct-1", ["dns:a.example.com", "dns:b.example.com"], NOW)
    result = run_order(
        cache,
        "acct-1",
        ["dns:a.example.com", "dns:b.example.com"],
        answers_for(preview),
        "key-9",
        NOW,
    )
    assert result["state"] == "valid"
    assert result["stage"] == "settle"
    assert result["stages"] == ["parse", "shape", "create", "authorize", "issue", "settle"]
    assert result["status"] == "valid"
    assert result["certificate"].startswith("cert-")
    assert order_view(cache, result["order_id"])["status"] == "valid"
    refused = run_order(cache, "acct-1", ["dns:c.example.com"], {}, "key-9", NOW)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "authorize"
    assert refused["reason"] == "unauthorized"
    assert refused["stages"] == ["parse", "shape", "create", "authorize"]
    assert refused["certificate"] is None
    wildcard = run_order(
        cache,
        "acct-1",
        ["dns:*.example.com"],
        answers_for(create_order(store(), "acct-1", ["dns:*.example.com"], NOW), "http-01"),
        "key-9",
        NOW,
    )
    assert wildcard["state"] == "rejected"
    assert wildcard["reason"] == "wildcard_requires_dns01"