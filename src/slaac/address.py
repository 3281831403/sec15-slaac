"""SLAAC interface identifiers, DAD timing and address lifetimes."""

from __future__ import annotations

import hashlib

ERROR = "invalid slaac request"
STAGES = ("config", "iid", "dad", "lifetime", "emit")
MODES = ("eui64", "stable")
POLICIES = ("strict", "loose")
DEFAULT_POLICY = "strict"
LIFECYCLES = ("tentative", "preferred", "deprecated", "invalid")
MAX_HOSTS = 16
MAX_NAME = 16
MAX_DOMAIN = 253
MAX_DOMAIN_LABELS = 4
PREFIX_HEX = 16
IID_HEX = 16
ADDRESS_HEX = 32
MAC_GROUPS = 6
MAX_NETID = 65535
MAX_TRANSMITS = 5
MAX_ELAPSED = 86400
HEX = frozenset("0123456789abcdef")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
DAD_UNIT_MS = 1000


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, size):
    if not isinstance(value, str) or not value.isascii() or len(value) != size:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME)
    if text[0] == "-" or text[-1] == "-":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _domain(value):
    text = _text(value, MAX_DOMAIN)
    labels = text.split(".")
    if not 2 <= len(labels) <= MAX_DOMAIN_LABELS:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def _mac(value):
    if isinstance(value, str):
        value = value.lower()
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    groups = value.split(":")
    if len(groups) != MAC_GROUPS:
        raise ValueError(ERROR)
    for group in groups:
        if len(group) != 2 or any(char not in HEX for char in group):
            raise ValueError(ERROR)
    octets = [int(group, 16) for group in groups]
    if not any(octets):
        raise ValueError(ERROR)
    if octets[5] & 0x01:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the timing budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "modes": list(MODES),
        "lifecycles": list(LIFECYCLES),
        "prefix_hex": PREFIX_HEX,
        "max_transmits": MAX_TRANSMITS,
        "dad_unit_ms": DAD_UNIT_MS,
    }


def parse_config(document):
    """Validate one SLAAC configuration document and freeze it."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"domain", "prefix", "netid", "dad", "hosts", "preferred", "valid"}:
        raise ValueError(ERROR)
    domain = _domain(document["domain"])
    prefix = _hex(document["prefix"], PREFIX_HEX)
    netid = _count(document["netid"], 0, MAX_NETID)
    dad = document["dad"]
    if not isinstance(dad, dict) or set(dad) != {"transmits"}:
        raise ValueError(ERROR)
    transmits = _count(dad["transmits"], 1, MAX_TRANSMITS)
    preferred = _count(document["preferred"], 1, MAX_ELAPSED)
    valid = _count(document["valid"], preferred + 1, MAX_ELAPSED)
    if transmits * DAD_UNIT_MS > preferred:
        raise ValueError(ERROR)
    hosts = document["hosts"]
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= MAX_HOSTS:
        raise ValueError(ERROR)
    frozen = []
    names = set()
    macs = set()
    for entry in hosts:
        if not isinstance(entry, dict) or set(entry) != {"host", "mac"}:
            raise ValueError(ERROR)
        host = _name(entry["host"])
        mac = _mac(entry["mac"])
        if host in names or mac in macs:
            raise ValueError(ERROR)
        names.add(host)
        macs.add(mac)
        frozen.append({"host": host, "mac": mac})
    return {
        "domain": domain,
        "prefix": prefix,
        "netid": netid,
        "dad_ms": transmits * DAD_UNIT_MS,
        "preferred": preferred,
        "valid": valid,
        "hosts": frozen,
    }


def eui64(mac):
    """Derive the modified EUI-64 interface identifier from one MAC."""
    address = _mac(mac).replace(":", "")
    octets = bytes.fromhex(address)
    first = octets[0] ^ 0x04
    return "%02x%02x%02x%s" % (first, octets[1], octets[2], octets[3:].hex())


def stable_iid(prefix, netid, mac):
    """Derive the stable-privacy identifier from prefix, network and MAC."""
    prefix = _hex(prefix, PREFIX_HEX)
    netid = _count(netid, 0, MAX_NETID)
    address = _mac(mac).replace(":", "")
    digest = hashlib.sha256((prefix + address + "%04x" % netid).encode("ascii")).digest()
    first = digest[0]
    return "%02x" % first + digest[1:8].hex()


def render(address):
    """Render a 128-bit address as eight lower-case hexadecimal groups."""
    if not isinstance(address, str) or len(address) != ADDRESS_HEX:
        raise ValueError(ERROR)
    if any(char not in HEX for char in address):
        raise ValueError(ERROR)
    return ":".join(address[index:index + 4] for index in range(0, ADDRESS_HEX, 4))


def form_address(state, host, mode):
    """Form the interface identifier and address for one host."""
    if mode not in MODES:
        raise ValueError(ERROR)
    entry = None
    for candidate in state["hosts"]:
        if candidate["host"] == host:
            entry = candidate
            break
    if entry is None:
        raise ValueError(ERROR)
    if mode == "eui64":
        iid = eui64(entry["mac"])
    else:
        iid = stable_iid(state["prefix"], state["netid"], entry["mac"])
    address = state["prefix"] + iid
    return {"iid": iid, "address": address, "text": render(address)}


def lifecycle_at(state, elapsed):
    """Classify one address at a number of seconds since formation."""
    elapsed = _count(elapsed, 0, MAX_ELAPSED)
    if elapsed < state["dad_ms"]:
        return "tentative"
    if elapsed <= state["preferred"]:
        return "preferred"
    if elapsed < state["valid"]:
        return "deprecated"
    return "invalid"


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "host": "",
        "iid": "",
        "address": "",
        "text": "",
        "lifecycle": "",
        "elapsed": 0,
        "policy": "",
    }


def run_lifecycle(document, request, policy=DEFAULT_POLICY):
    """Walk config, iid, dad, lifetime and emit for one host request."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_config(document)
    except (ValueError, TypeError):
        return _reject("config", "slaac_document")
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"host", "mode", "elapsed", "conflict"}:
        raise ValueError(ERROR)
    elapsed = _count(request["elapsed"], 0, MAX_ELAPSED)
    conflict = bool(request["conflict"])
    if not isinstance(conflict, bool):
        raise ValueError(ERROR)
    formed = form_address(state, _name(request["host"]), request["mode"])
    if conflict and elapsed <= state["dad_ms"]:
        return _reject("dad", "dad_conflict")
    state_name = lifecycle_at(state, elapsed)
    if state_name == "invalid":
        return _reject("lifetime", "address_expired")
    if state_name == "deprecated" and policy == "loose":
        return _reject("emit", "deprecated_address")
    return {
        "state": state_name,
        "stage": "emit",
        "reason": "deprecated" if state_name == "deprecated" else "",
        "stages": list(STAGES),
        "host": request["host"],
        "iid": formed["iid"],
        "address": formed["address"],
        "text": formed["text"],
        "lifecycle": state_name,
        "elapsed": elapsed,
        "policy": policy,
    }