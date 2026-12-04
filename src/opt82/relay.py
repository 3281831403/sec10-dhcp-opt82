"""DHCP option 82 relay agent information: sub options, policy and binding.

A relay record is a semicolon separated key value string carrying ``giaddr``,
``subs``, ``policy``, ``hop`` and ``auth``.  Sub options are a hex TLV string,
each entry being type, length and value.  The auth value is HMAC-SHA256 over
``giaddr|subs|policy|hop``.

``evaluate`` walks parse, policy, auth, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress

VERSION = "1"
MAX_FIELDS = 5
MAX_SUBS = 2
MAX_HOP = 16
MIN_SECRET = 16
MAX_SECRET = 64
SUBTYPES = ("01", "02")
POLICIES = ("drop", "keep", "replace")
STATES = ("idle", "relayed", "dropped", "bound")
EVENTS = ("relay", "drop", "bind")
TERMINAL = ("dropped", "bound")
_FIELDS = ("giaddr", "subs", "policy", "hop", "auth")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "relay"): "relayed",
    ("relayed", "bind"): "bound",
    ("idle", "drop"): "dropped",
    ("relayed", "drop"): "dropped",
}
_NEED_STATE = {
    "relay": ("idle",),
    "bind": ("relayed",),
    "drop": ("idle", "relayed"),
}
_ERROR = "invalid option82 relay record"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "giaddr": None,
    "policy": None,
    "hop": None,
    "auth_ok": False,
    "state": None,
}


def _fields(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    return fields, tuple(sorted(seen))


def _number(text, maximum):
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not 0 <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def parse_suboptions(text):
    """Return the sub option pairs in order, rejecting repeats and damage."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    raw = text.strip().lower()
    if not raw or len(raw) % 2 or not set(raw) <= _HEX:
        raise ValueError(_ERROR)
    pairs = []
    kinds = []
    index = 0
    while index < len(raw):
        if index + 4 > len(raw):
            raise ValueError(_ERROR)
        kind = raw[index:index + 2]
        length = int(raw[index + 2:index + 4], 16)
        if length == 0:
            raise ValueError(_ERROR)
        value = raw[index + 4:index + 4 + length * 2]
        if len(value) != length * 2:
            raise ValueError(_ERROR)
        if kind not in SUBTYPES:
            raise ValueError(_ERROR)
        if kind in kinds:
            raise ValueError(_ERROR)
        kinds.append(kind)
        pairs.append((kind, value))
        index += 4 + length * 2
    if not 1 <= len(pairs) <= MAX_SUBS:
        raise ValueError(_ERROR)
    return tuple(pairs)


def encode_suboptions(pairs):
    """Return the canonical TLV hex string for the given pairs."""
    if not isinstance(pairs, (tuple, list)) or not pairs:
        raise ValueError(_ERROR)
    encoded = "".join(
        "%s%02x%s" % (kind, len(value) // 2, value) for kind, value in pairs)
    checked = parse_suboptions(encoded)
    return "".join("%s%02x%s" % (kind, len(value) // 2, value)
                   for kind, value in checked)


def parse_relay(text):
    """Return one relay record with checked address, TLVs, policy and hop."""
    fields, seen = _fields(text)
    if set(fields) != set(_FIELDS):
        raise ValueError(_ERROR)
    try:
        address = ipaddress.IPv4Address(fields["giaddr"].strip())
    except ValueError:
        raise ValueError(_ERROR) from None
    if int(address) == 0:
        raise ValueError(_ERROR)
    subs = parse_suboptions(fields["subs"])
    policy = fields["policy"].lower()
    if policy not in POLICIES:
        raise ValueError(_ERROR)
    hop = _number(fields["hop"], MAX_HOP)
    if hop < 1:
        raise ValueError(_ERROR)
    auth = fields["auth"].lower()
    if len(auth) != 64 or not set(auth) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "giaddr": str(address),
        "subs": subs,
        "policy": policy,
        "hop": hop,
        "auth": auth,
        "fields": seen,
    }


def relay_mac(relay, secret):
    """Return the HMAC-SHA256 hex over address, TLVs, policy and hop."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(relay, dict):
        raise ValueError(_ERROR)
    raw = "|".join((
        str(relay["giaddr"]),
        encode_suboptions(relay["subs"]),
        str(relay["policy"]),
        str(relay["hop"]),
    )).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_mac(relay, secret):
    """Return True only when the whole relay MAC matches."""
    if not isinstance(relay, dict):
        raise ValueError(_ERROR)
    given = relay["auth"].lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, relay_mac(relay, secret))


def lease_key(relay):
    """Return the binding key built from the relay address and circuit id."""
    if not isinstance(relay, dict):
        raise ValueError(_ERROR)
    circuit = None
    remote = None
    for kind, value in relay["subs"]:
        if kind == "01":
            circuit = value
        elif kind == "02":
            remote = value
    if circuit is not None:
        return "%s|%s" % (relay["giaddr"], circuit)
    if remote is not None:
        return "%s|%s" % (relay["giaddr"], remote)
    raise ValueError(_ERROR)


def relay_step(state, event):
    """Return the successor relay state; dropped and bound are final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic relay verdict."""
    result = dict(_EMPTY)
    try:
        relay = parse_relay(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["giaddr"] = relay["giaddr"]
    result["hop"] = relay["hop"]
    result["stage"] = "policy"
    result["reason"] = "bad_policy"
    if relay["policy"] == "replace" and relay["hop"] != 1:
        return result
    result["policy"] = relay["policy"]
    result["stage"] = "auth"
    result["reason"] = "bad_mac"
    try:
        signed = verify_mac(relay, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["auth_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = relay_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_SUBS",
    "MAX_HOP",
    "SUBTYPES",
    "POLICIES",
    "STATES",
    "EVENTS",
    "parse_suboptions",
    "encode_suboptions",
    "parse_relay",
    "relay_mac",
    "verify_mac",
    "lease_key",
    "relay_step",
    "evaluate",
]
