"""Public smoke tests for the SLAAC address exercise."""

from __future__ import annotations

import hashlib

import pytest

from slaac import (
    LIFECYCLES,
    MODES,
    POLICIES,
    STAGES,
    eui64,
    form_address,
    lifecycle_at,
    parse_config,
    profile,
    render,
    run_lifecycle,
    stable_iid,
)

PREFIX = "20010db800ab0000"
MAC_A = "02:00:5e:10:00:01"
MAC_B = "00:1a:2b:3c:4d:5e"


def config(hosts=None, netid=7, transmits=3, domain="slaac.lab.example", prefix=PREFIX,
           preferred=6000, valid=7200):
    return {
        "domain": domain,
        "prefix": prefix,
        "netid": netid,
        "dad": {"transmits": transmits},
        "hosts": list([{"host": "h1", "mac": MAC_A}, {"host": "h2", "mac": MAC_B}]
                      if hosts is None else hosts),
        "preferred": preferred,
        "valid": valid,
    }


def request(host="h1", mode="eui64", elapsed=6000, conflict=False):
    return {"host": host, "mode": mode, "elapsed": elapsed, "conflict": conflict}


def oracle_eui64(mac):
    octets = bytes.fromhex(mac.replace(":", ""))
    return "%02x%02x%02xfffe%s" % (octets[0] ^ 0x02, octets[1], octets[2], octets[3:].hex())


def oracle_stable(prefix, netid, mac):
    digest = hashlib.sha256((prefix + "%04x" % netid + mac.replace(":", "")).encode()).digest()
    return "%02x" % (digest[0] & 0xFD) + digest[1:8].hex()


def test_config_bounds_and_mac_shape():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["modes"] == list(MODES)
    assert prof["lifecycles"] == list(LIFECYCLES)
    assert prof["policies"] == list(POLICIES)
    assert prof["dad_unit_ms"] == 1000
    state = parse_config(config())
    assert [entry["host"] for entry in state["hosts"]] == ["h1", "h2"]
    assert state["dad_ms"] == 3000
    for bad in (
        config(hosts=[{"host": "h1", "mac": "02:00:5E:10:00:01"}]),
        config(hosts=[{"host": "h1", "mac": "03:00:5e:10:00:01"}]),
        config(hosts=[{"host": "h1", "mac": "00:00:00:00:00:00"}]),
        config(hosts=[{"host": "h1", "mac": "02:00:5e:10:00"}]),
        config(hosts=[{"host": "h1", "mac": MAC_A}, {"host": "h2", "mac": MAC_A}]),
        config(hosts=[{"host": "h1", "mac": MAC_A}, {"host": "h1", "mac": MAC_B}]),
        config(netid=65536),
        config(transmits=0),
        config(transmits=6),
        config(prefix="20010DB800AB0000"),
        config(prefix="20010db800ab"),
        config(domain="SLAAC.lab.example"),
        config(preferred=0),
        config(valid=6000),
        config(transmits=5, preferred=4000),
        dict(config(), extra=1),
    ):
        with pytest.raises(ValueError):
            parse_config(bad)


def test_eui64_flips_the_universal_bit():
    assert eui64(MAC_A) == "00005efffe100001"
    assert eui64(MAC_B) == "021a2bfffe3c4d5e"
    assert eui64(MAC_A) == oracle_eui64(MAC_A)
    assert eui64(MAC_B) == oracle_eui64(MAC_B)
    assert len(eui64(MAC_A)) == 16
    with pytest.raises(ValueError):
        eui64("02:00:5e:10:00")
    assert eui64("0e:11:22:33:44:55") == "0c1122fffe334455"


def test_stable_iid_hashes_prefix_network_and_mac():
    assert stable_iid(PREFIX, 7, MAC_A) == oracle_stable(PREFIX, 7, MAC_A)
    assert stable_iid(PREFIX, 8, MAC_A) != stable_iid(PREFIX, 7, MAC_A)
    assert stable_iid(PREFIX, 7, MAC_A) != stable_iid(PREFIX, 7, MAC_B)
    value = stable_iid(PREFIX, 7, MAC_A)
    assert len(value) == 16
    assert int(value[:2], 16) & 0x02 == 0
    state = parse_config(config())
    formed = form_address(state, "h2", "stable")
    assert formed["address"] == PREFIX + value.replace(value, oracle_stable(PREFIX, 7, MAC_B))
    assert formed["iid"] == oracle_stable(PREFIX, 7, MAC_B)
    assert formed["text"] == render(formed["address"])
    with pytest.raises(ValueError):
        form_address(state, "h2", "randomize")
    with pytest.raises(ValueError):
        form_address(state, "h9", "stable")
    assert render("f" * 32)[4] == ":" and render("f" * 32).count(":") == 7


def test_dad_window_and_conflict():
    document = config(transmits=5)
    early = run_lifecycle(document, request(elapsed=4999, conflict=True))
    assert early["state"] == "rejected" and early["stage"] == "dad"
    assert early["reason"] == "dad_conflict" and early["stages"] == list(STAGES[:3])
    late = run_lifecycle(document, request(elapsed=5000, conflict=True))
    assert late["state"] == "preferred" and late["lifecycle"] == "preferred"
    state = parse_config(document)
    assert state["dad_ms"] == 5000
    assert lifecycle_at(state, 4999) == "tentative"
    assert lifecycle_at(state, 5000) == "preferred"
    assert lifecycle_at(state, 0) == "tentative"
    cleared = run_lifecycle(document, request(elapsed=100, conflict=False))
    assert cleared["state"] == "tentative" and cleared["stage"] == "emit"
    assert cleared["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        run_lifecycle(document, dict(request(), conflict=1))
    with pytest.raises(ValueError):
        run_lifecycle(document, request(elapsed=86401))


def test_lifetime_boundaries_and_policy():
    state = parse_config(config())
    assert lifecycle_at(state, 5999) == "preferred"
    assert lifecycle_at(state, 6000) == "deprecated"
    assert lifecycle_at(state, 7199) == "deprecated"
    assert lifecycle_at(state, 7200) == "invalid"
    strict = run_lifecycle(config(), request(elapsed=6000))
    assert strict["state"] == "rejected" and strict["stage"] == "emit"
    assert strict["reason"] == "deprecated_address" and strict["stages"] == list(STAGES)
    assert strict["address"] == "" and strict["iid"] == "" and strict["host"] == ""
    assert strict["lifecycle"] == "" and strict["policy"] == ""
    loose = run_lifecycle(config(), request(elapsed=6000), policy="loose")
    assert loose["state"] == "deprecated" and loose["reason"] == "deprecated"
    expired = run_lifecycle(config(), request(elapsed=7200))
    assert expired["state"] == "rejected" and expired["stage"] == "lifetime"
    assert expired["reason"] == "address_expired" and expired["stages"] == list(STAGES[:4])
    with pytest.raises(ValueError):
        run_lifecycle(config(), request(), policy="open")