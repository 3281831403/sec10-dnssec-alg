"""Public smoke tests for the DNSSEC algorithm guard."""

from __future__ import annotations

import pytest

from dnsalg import (
    ALGORITHMS,
    DIGESTS,
    PROTOCOL,
    STAGES,
    ZONE_FLAG,
    ds_digest,
    key_tag,
    open_validation,
    parameters,
    parse_dnskey,
    parse_ds,
    parse_rrsig,
    serial_compare,
    validate_rrset,
)

OWNER = "www.example.com"
KEY = b"\x11" * 32


def wire(text):
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in text.split(".")) + b"\x00"


def dnskey(flags=ZONE_FLAG, protocol=PROTOCOL, algorithm=8, key=KEY):
    return flags.to_bytes(2, "big") + bytes([protocol, algorithm]) + key


def rrsig(stamp, algorithm=8, labels=3, inception=1000, expiration=2000, signer=OWNER, signature=b"\xaa" * 32):
    head = (1).to_bytes(2, "big") + bytes([algorithm, labels])
    head += (3600).to_bytes(4, "big") + expiration.to_bytes(4, "big")
    head += inception.to_bytes(4, "big") + stamp.to_bytes(2, "big")
    return head + wire(signer) + signature


def ds(stamp, algorithm=8, digest_type=2, digest=None, material=None, owner=OWNER):
    body = ds_digest(owner, material, digest_type) if digest is None else digest
    return stamp.to_bytes(2, "big") + bytes([algorithm, digest_type]) + body


def case(material=None, sig=None, signer=None, owner=OWNER):
    material = dnskey() if material is None else material
    stamp = key_tag(material)
    left = {"stamp": stamp}
    left.update(sig or {})
    right = {"stamp": stamp, "material": material}
    right.update(signer or {})
    return rrsig(**left), material, ds(**right)


def test_record_parsing_and_signer_labels() -> None:
    signature = parse_rrsig(rrsig(key_tag(dnskey())))
    assert signature["signer"] == ["www", "example", "com"]
    assert signature["labels"] == 3
    with pytest.raises(ValueError):
        parse_rrsig(rrsig(key_tag(dnskey()), signature=b""))
    with pytest.raises(ValueError):
        parse_rrsig(rrsig(key_tag(dnskey()), signer="a" * 64 + ".example.com"))
    key = parse_dnskey(dnskey())
    assert (key["flags"], key["protocol"], key["algorithm"]) == (ZONE_FLAG, PROTOCOL, 8)
    assert parse_ds(ds(key_tag(dnskey()), material=dnskey()))["digest_type"] == 2
    assert parameters()["protocol"] == PROTOCOL


def test_label_count_and_wildcard_matrix() -> None:
    good = open_validation(*case(), OWNER, 1500)
    assert good["state"] == "guarded"
    assert good["wildcard"] is False
    wild = open_validation(*case(sig={"labels": 2}), OWNER, 1500)
    assert wild["state"] == "guarded" and wild["wildcard"] is True
    for count in (0, 1, 4):
        verdict = open_validation(*case(sig={"labels": count}), OWNER, 1500)
        assert (verdict["stage"], verdict["reason"]) == ("labels", "label_mismatch")
    elsewhere = open_validation(*case(sig={"signer": "example.com"}), OWNER, 1500)
    assert (elsewhere["stage"], elsewhere["reason"]) == ("labels", "signer_mismatch")


def test_validity_window_boundaries() -> None:
    assert serial_compare(1, 2) == -1
    assert serial_compare(2, 1) == 1
    assert serial_compare(7, 7) == 0
    assert serial_compare(0xFFFFFFFF, 1) == -1
    start = open_validation(*case(sig={"inception": 1000, "expiration": 2000}), OWNER, 1000)
    assert start["state"] == "guarded"
    before = open_validation(*case(sig={"inception": 1000, "expiration": 2000}), OWNER, 999)
    assert (before["stage"], before["reason"]) == ("time", "not_yet_valid")
    close = open_validation(*case(sig={"inception": 1000, "expiration": 2000}), OWNER, 2000)
    assert (close["stage"], close["reason"]) == ("time", "expired")


def test_key_flags_protocol_and_tag_agreement() -> None:
    assert open_validation(*case(), OWNER, 1500)["state"] == "guarded"
    weak = dnskey(protocol=2)
    verdict = open_validation(*case(material=weak), OWNER, 1500)
    assert (verdict["stage"], verdict["reason"]) == ("digest", "bad_protocol")
    plain = dnskey(flags=0x0001)
    verdict = open_validation(*case(material=plain), OWNER, 1500)
    assert verdict["reason"] == "not_zone_key"
    shifted = open_validation(*case(sig={"stamp": key_tag(dnskey()) - 1}), OWNER, 1500)
    assert shifted["reason"] == "key_tag_mismatch"
    assert open_validation(*case(), OWNER, 1500)["stages"] == STAGES


def test_delegation_signer_digest() -> None:
    assert open_validation(*case(), OWNER, 1500)["state"] == "guarded"
    empty = open_validation(*case(signer={"digest": b"\x00" * 32}), OWNER, 1500)
    assert (empty["stage"], empty["reason"]) == ("digest", "ds_digest_mismatch")
    short = ds_digest(OWNER, dnskey(), 2)[:16] + b"\x00" * 16
    clipped = open_validation(*case(signer={"digest": short}), OWNER, 1500)
    assert (clipped["stage"], clipped["reason"]) == ("digest", "ds_digest_mismatch")
    swapped = open_validation(*case(signer={"algorithm": 13}), OWNER, 1500)
    assert swapped["reason"] == "ds_algorithm_mismatch"
    stronger = dnskey(algorithm=13)
    assert open_validation(*case(material=stronger, sig={"algorithm": 13}, signer={"algorithm": 13}), OWNER, 1500)["state"] == "guarded"
    assert DIGESTS[2] == "SHA256" and ALGORITHMS[8] == "RSASHA256"