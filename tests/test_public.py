"""Public smoke tests for DHCP option 82 relay handling."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from opt82 import (
    encode_suboptions,
    evaluate,
    lease_key,
    parse_relay,
    parse_suboptions,
    relay_mac,
    relay_step,
    verify_mac,
)

SECRET = "opt82-shared-secret-1"
SUB1 = "0104aabbccdd"
SUB2 = "0204deadbeef"
SUBS = SUB1 + SUB2


def relay_text(giaddr="10.0.0.1", subs=SUBS, policy="keep", hop=2, auth=None):
    if auth is None:
        raw = "|".join((giaddr, subs.lower(), policy, str(hop)))
        auth = hmac.new(SECRET.encode("utf-8"), raw.encode("utf-8"),
                        hashlib.sha256).hexdigest()
    return "giaddr=%s; subs=%s; policy=%s; hop=%d; auth=%s" % (
        giaddr, subs, policy, hop, auth)


CTX = {"state": "idle", "event": "relay", "secret": SECRET}


def test_suboption_tlv() -> None:
    assert parse_suboptions(SUB1) == (("01", "aabbccdd"),)
    assert parse_suboptions(SUBS) == (("01", "aabbccdd"), ("02", "deadbeef"))
    assert parse_suboptions(SUB1.upper()) == (("01", "aabbccdd"),)
    assert encode_suboptions((("01", "aabbccdd"),)) == SUB1
    assert encode_suboptions(parse_suboptions(SUBS)) == SUBS
    for bad in ("0104aabb", "0104aabbccdd0104aabbccdd", "0104aabbcc",
                "0100", "0304aabbccdd", "010", "zz", ""):
        with pytest.raises(ValueError):
            parse_suboptions(bad)


def test_relay_surface() -> None:
    relay = parse_relay(relay_text())
    assert relay["fields"] == ("auth", "giaddr", "hop", "policy", "subs")
    assert (relay["giaddr"], relay["policy"], relay["hop"]) == (
        "10.0.0.1", "keep", 2)
    assert relay["subs"] == (("01", "aabbccdd"), ("02", "deadbeef"))
    assert parse_relay(relay_text(policy="KEEP"))["policy"] == "keep"
    for bad in (
        relay_text(giaddr="0.0.0.0"),
        relay_text(hop=17),
        relay_text(hop=0),
        relay_text(policy="tag"),
        relay_text() + "; note=1",
        relay_text().replace("hop=2", "hop=02"),
    ):
        with pytest.raises(ValueError):
            parse_relay(bad)


def test_mac_binds_policy_and_whole_value() -> None:
    relay = parse_relay(relay_text())
    assert relay_mac(relay, SECRET) == relay["auth"]
    assert verify_mac(relay, SECRET) is True
    assert verify_mac(dict(relay, auth=relay["auth"].upper()), SECRET) is True
    assert verify_mac(dict(relay, policy="drop"), SECRET) is False
    assert verify_mac(dict(relay, hop=3), SECRET) is False
    assert verify_mac(dict(relay, giaddr="10.0.0.2"), SECRET) is False
    assert verify_mac(dict(relay, auth=relay["auth"][:32] + "f" * 32),
                      SECRET) is False
    with pytest.raises(ValueError):
        relay_mac(relay, "short")


def test_lease_key_and_encoding() -> None:
    relay = parse_relay(relay_text())
    assert lease_key(relay) == "10.0.0.1|aabbccdd"
    assert lease_key(parse_relay(relay_text(subs=SUB2))) == "10.0.0.1|deadbeef"
    assert encode_suboptions((("02", "deadbeef"),)) == SUB2
    with pytest.raises(ValueError):
        encode_suboptions(())
    with pytest.raises(ValueError):
        encode_suboptions((("01", "aabbccdd"), ("01", "deadbeef")))
    with pytest.raises(ValueError):
        lease_key({"giaddr": "10.0.0.1", "subs": ()})


def test_ladder_and_pipeline() -> None:
    assert relay_step("idle", "relay") == "relayed"
    assert relay_step("relayed", "bind") == "bound"
    assert relay_step("idle", "drop") == "dropped"
    assert relay_step("relayed", "drop") == "dropped"
    for event in ("relay", "drop", "bind"):
        with pytest.raises(ValueError):
            relay_step("bound", event)
        with pytest.raises(ValueError):
            relay_step("dropped", event)
    with pytest.raises(ValueError):
        relay_step("idle", "bind")
    out = evaluate(relay_text(), dict(CTX))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "giaddr": "10.0.0.1",
        "policy": "keep",
        "hop": 2,
        "auth_ok": True,
        "state": "relayed",
    }
    assert evaluate(relay_text(policy="replace"), dict(CTX))["reason"] == \
        "bad_policy"
    assert evaluate(relay_text(policy="replace", hop=1),
                    dict(CTX))["verdict"] == "allow"
    assert evaluate(relay_text(auth="0" * 64), dict(CTX))["reason"] == "bad_mac"