# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for the verified NSEC negative-proof cache and Resolver integration."""

import copy
from types import SimpleNamespace

import pytest

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import dns.zone
from dns.proofcache import NegativeProofCache

from .keys import test_dnskeys
from . import test_dnssec as dnssec_fixtures

pytestmark = pytest.mark.skipif(
    not dns.dnssec._have_pyca, reason="python cryptography is required for DNSSEC tests"
)

NOW = 1_760_000_000
ZONE = dns.name.from_text("example.")
QNAME = dns.name.from_text("empty.example.")
ED25519_KEY = test_dnskeys[4]


class MutableClock:
    def __init__(self, now: float = NOW) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(scope="module")
def private_key():
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    return load_pem_private_key(ED25519_KEY.private_pem.encode(), password=None)


@pytest.fixture(scope="module")
def dnskey_rdata():
    return dns.rdata.from_text(
        dns.rdataclass.IN, dns.rdatatype.DNSKEY, ED25519_KEY.dnskey
    )


@pytest.fixture
def dnskey_rrset(dnskey_rdata):
    return dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)


def make_cache(dnskey_rrset, clock=None):
    return NegativeProofCache({ZONE: dnskey_rrset}, clock=clock or MutableClock())


def sign_rrset(rrset, private_key, dnskey_rdata, expiration, inception=NOW - 3600):
    rrsig = dns.dnssec.sign(
        rrset,
        private_key,
        ZONE,
        dnskey_rdata,
        inception=inception,
        expiration=expiration,
    )
    return dns.rrset.from_rdata(rrset.name, rrset.ttl, rrsig)


def zone_to_message(zone):
    message = dns.message.QueryMessage()
    message.flags = dns.flags.QR | dns.flags.AA
    for name, rdataset in zone.iterate_rdatasets():
        message.authority.append(
            dns.rrset.from_rdata(name, rdataset.ttl, *list(rdataset))
        )
    return message


@pytest.fixture(scope="module")
def signed_fixture_message(private_key, dnskey_rdata):
    # Reuse tests/test_dnssec.py's delegation-bearing zone and sign it with a
    # key from tests/keys.py.  The two added names exercise wildcard absence
    # and presence.
    zone_text = dnssec_fixtures.test_zone_sans_nsec + """
alias.example. 300 IN CNAME target.example.
anchored.wildtest.example. 300 IN A 192.0.2.7
*.wild.example. 300 IN A 192.0.2.6
"""
    zone = dns.zone.from_text(zone_text, "example.", relativize=False)
    dns.dnssec.sign_zone(
        zone,
        keys=[(private_key, dnskey_rdata)],
        inception=NOW - 3600,
        expiration=NOW + 86_400,
    )
    return zone_to_message(zone)


@pytest.fixture
def fixture_cache(signed_fixture_message, dnskey_rrset):
    clock = MutableClock()
    cache = make_cache(dnskey_rrset, clock)
    report = cache.import_response(signed_fixture_message)
    assert report.accepted_soa == 1
    assert report.accepted_nsec >= 5
    return SimpleNamespace(cache=cache, clock=clock, report=report)


def positive_response_for(request):
    q = request.question[0]
    query = dns.message.make_query(q.name, q.rdtype, q.rdclass)
    response = dns.message.make_response(query)
    if q.rdtype == dns.rdatatype.AAAA:
        rdata_text = "2001:db8::1"
    else:
        rdata_text = "192.0.2.10"
    rdata = dns.rdata.from_text(q.rdclass, q.rdtype, rdata_text)
    response.answer.append(dns.rrset.from_rdata(q.name, 60, rdata))
    response.index = None
    return response


def install_udp_mock(monkeypatch, responder=positive_response_for):
    state = SimpleNamespace(calls=0)

    def fake_udp(request, *args, **kwargs):
        state.calls += 1
        return responder(request)

    monkeypatch.setattr(dns.query, "udp", fake_udp)
    return state


# ---------------------------------------------------------------------------
# Requirements 2-4: verification, NODATA, NXDOMAIN, ENT and delegation.
# ---------------------------------------------------------------------------


def test_existing_test_dnssec_rsa_fixture_still_validates():
    # Directly exercise the pre-signed regional vectors in test_dnssec.py.
    dns.dnssec.validate(
        dnssec_fixtures.abs_soa,
        dnssec_fixtures.abs_soa_rrsig,
        dnssec_fixtures.abs_keys,
        None,
        dnssec_fixtures.when,
    )


def test_fixture_nodata_type_and_cname_rules(fixture_cache):
    cache = fixture_cache.cache

    decision = cache.lookup("ns1.example.", dns.rdatatype.AAAA)
    assert decision is not None
    assert decision.kind == "nodata"

    assert cache.lookup("ns1.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:type-or-alias-exists"

    assert cache.lookup("alias.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:type-or-alias-exists"


def test_fixture_empty_nonterminal_is_not_nxdomain(fixture_cache):
    cache = fixture_cache.cache
    # foo.example. is an ancestor of bar.foo.example. in the fixture.
    assert cache.lookup("foo.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:empty-nonterminal"


def test_fixture_nxdomain_proves_name_and_wildcard_absence(fixture_cache):
    cache = fixture_cache.cache
    decision = cache.lookup("missing.example.", dns.rdatatype.A)
    assert decision is not None
    assert decision.kind == "nxdomain"
    assert decision.closest_encloser == ZONE
    assert decision.next_closer == dns.name.from_text("missing.example.")
    assert decision.wildcard == dns.name.from_text("*.example.")
    assert all(proof for proof in decision.nsecs)

    deep = cache.lookup("nope.anchored.wildtest.example.", dns.rdatatype.A)
    assert deep is not None
    assert deep.kind == "nxdomain"
    assert deep.closest_encloser == dns.name.from_text("anchored.wildtest.example.")
    assert deep.wildcard == dns.name.from_text("*.anchored.wildtest.example.")


def test_fixture_existing_wildcard_blocks_nxdomain(fixture_cache):
    cache = fixture_cache.cache
    assert cache.lookup("something.wild.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:wildcard-exists"


def test_parent_proof_does_not_cross_delegation(fixture_cache):
    cache = fixture_cache.cache
    # The tests/test_dnssec.py zone contains sub.example. as a delegation.
    assert cache.lookup("deep.sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"
    assert cache.lookup("a.b.sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"
    # The parent bitmap also must not answer for data at the cut itself.
    assert cache.lookup("sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"


def test_tampered_nsec_and_ad_only_are_not_trusted(
    signed_fixture_message, dnskey_rrset
):
    clock = MutableClock()

    tampered = copy.deepcopy(signed_fixture_message)
    for rrset in tampered.authority:
        if rrset.rdtype == dns.rdatatype.NSEC:
            rrset.ttl += 1
            break
    cache = make_cache(dnskey_rrset, clock)
    with pytest.raises(dns.dnssec.ValidationFailure):
        cache.import_response(tampered)
    assert len(cache) == 0

    ad_only = dns.message.QueryMessage()
    ad_only.flags = dns.flags.QR | dns.flags.AA | dns.flags.AD
    ad_only.find_rrset(
        ad_only.authority, ZONE, dns.rdataclass.IN, dns.rdatatype.SOA, create=True
    ).add(
        dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            "ns1.example. admin.example. 1 7200 3600 1209600 300",
        )
    )
    ad_only.find_rrset(
        ad_only.authority,
        dns.name.from_text("missing.example."),
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        create=True,
    ).add(
        dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.NSEC,
            "z.example. NSEC RRSIG",
        )
    )
    ad_cache = make_cache(dnskey_rrset, clock)
    with pytest.raises(dns.dnssec.ValidationFailure):
        ad_cache.import_response(ad_only)
    assert len(ad_cache) == 0


def test_wrong_fixed_key_does_not_validate(signed_fixture_message):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    wrong_key = dns.dnssec.make_dnskey(
        public_key=private.public_key(),
        algorithm=dns.dnssec.Algorithm.ED25519,
        flags=256,
    )
    cache = NegativeProofCache({ZONE: dns.rrset.from_rdata(ZONE, 3600, wrong_key)})
    with pytest.raises(dns.dnssec.ValidationFailure):
        cache.import_response(signed_fixture_message)
    assert len(cache) == 0


# ---------------------------------------------------------------------------
# Requirement 5: independent TTL, SOA minimum and RRSIG expiration boundaries.
# ---------------------------------------------------------------------------


def make_nodata_bundle(
    private_key,
    dnskey_rdata,
    *,
    nsec_ttl=300,
    soa_ttl=300,
    minimum=300,
    nsec_sig_expiration=NOW + 300,
    soa_sig_expiration=NOW + 300,
):
    clock = MutableClock()
    key_rrset = dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)
    cache = NegativeProofCache({ZONE: key_rrset}, clock=clock)

    soa = dns.rrset.from_text(
        ZONE,
        soa_ttl,
        dns.rdataclass.IN,
        dns.rdatatype.SOA,
        "ns1.example. admin.example. 1 7200 3600 1209600 " + str(minimum),
    )
    nsec = dns.rrset.from_text(
        QNAME,
        nsec_ttl,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        "z.example. RRSIG NSEC",
    )
    soa_sig = sign_rrset(soa, private_key, dnskey_rdata, expiration=soa_sig_expiration)
    nsec_sig = sign_rrset(
        nsec, private_key, dnskey_rdata, expiration=nsec_sig_expiration
    )

    query = dns.message.make_query(QNAME, dns.rdatatype.AAAA)
    message = dns.message.make_response(query)
    message.flags |= dns.flags.AA | dns.flags.AD
    message.authority.extend([soa, soa_sig, nsec, nsec_sig])

    report = cache.import_response(message)
    expected_expiry = min(
        NOW + nsec_ttl,
        NOW + min(soa_ttl, minimum),
        nsec_sig_expiration,
        soa_sig_expiration,
    )
    assert report.expires_at == expected_expiry
    return SimpleNamespace(
        cache=cache,
        clock=clock,
        message=message,
        expiry=expected_expiry,
    )


@pytest.mark.parametrize(
    "kwargs,boundary",
    [
        ({"nsec_ttl": 7}, NOW + 7),
        ({"minimum": 5}, NOW + 5),
        ({"soa_ttl": 3, "minimum": 300}, NOW + 3),
        ({"nsec_sig_expiration": NOW + 11}, NOW + 11),
        ({"soa_sig_expiration": NOW + 13}, NOW + 13),
    ],
)
def test_proof_lifetime_boundaries(private_key, dnskey_rdata, kwargs, boundary):
    bundle = make_nodata_bundle(private_key, dnskey_rdata, **kwargs)
    cache, clock = bundle.cache, bundle.clock

    clock.now = boundary - 1
    decision = cache.lookup(QNAME, dns.rdatatype.AAAA)
    assert decision is not None
    assert decision.expires_at == boundary
    assert decision.ttl_at(clock()) == 1

    clock.now = boundary
    assert cache.lookup(QNAME, dns.rdatatype.AAAA) is None


# ---------------------------------------------------------------------------
# Requirement 6: Answer/message TTL linkage and old answer cache.
# ---------------------------------------------------------------------------


def test_answer_chaining_and_old_cache_cannot_extend_life(private_key, dnskey_rdata):
    bundle = make_nodata_bundle(private_key, dnskey_rdata, nsec_ttl=7, minimum=300)
    cache, clock = bundle.cache, bundle.clock

    answer = cache.answer(QNAME, dns.rdatatype.AAAA)
    assert answer is not None
    assert answer.chaining_result.minimum_ttl == 7
    assert answer.response.resolve_chaining().minimum_ttl == 7
    assert answer.expiration == NOW + 7
    assert answer.is_expired() is False

    old_cache = dns.resolver.Cache()
    key = (QNAME, dns.rdatatype.AAAA, dns.rdataclass.IN)
    old_cache.put(key, answer)
    assert old_cache.get(key) is answer

    clock.advance(6)
    assert old_cache.get(key) is answer
    clock.advance(1)
    assert old_cache.get(key) is None

    # The explicit received-message import/binding path has the same bound.
    clock.now = NOW
    bound = cache.bind_imported_response(bundle.message)
    assert bound.chaining_result.minimum_ttl == 7
    assert bound.response.resolve_chaining().minimum_ttl == 7
    assert bound.expiration == NOW + 7
    another_cache = dns.resolver.LRUCache(max_size=4)
    another_cache.put(key, bound)
    clock.advance(7)
    assert another_cache.get(key) is None


# ---------------------------------------------------------------------------
# Requirement 8: Resolver integration, serialization and fallback.
# ---------------------------------------------------------------------------


def test_resolver_uses_proof_without_dns_query(
    monkeypatch, fixture_cache, signed_fixture_message
):
    udp = install_udp_mock(monkeypatch)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = fixture_cache.cache

    with pytest.raises(dns.resolver.NXDOMAIN) as exc_info:
        resolver.resolve("missing.example.", dns.rdatatype.A)
    assert udp.calls == 0
    nx_response = exc_info.value.response(dns.name.from_text("missing.example."))
    wire = nx_response.to_wire()
    parsed = dns.message.from_wire(wire)
    assert parsed.rcode() == dns.rcode.NXDOMAIN
    assert parsed.question[0].name == dns.name.from_text("missing.example.")
    # Re-serialization of the parsed message must also work.
    dns.message.from_wire(parsed.to_wire())

    with pytest.raises(dns.resolver.NoAnswer) as no_answer:
        resolver.resolve("ns1.example.", dns.rdatatype.AAAA)
    assert udp.calls == 0
    no_answer.value.response().to_wire()

    answer = resolver.resolve(
        "ns1.example.", dns.rdatatype.AAAA, raise_on_no_answer=False
    )
    assert answer is not None
    assert answer.rrset is None
    assert udp.calls == 0
    answer.response.to_wire()


def test_resolver_falls_back_for_missing_disabled_expired_and_nsec3(
    monkeypatch, private_key, dnskey_rdata
):
    udp = install_udp_mock(monkeypatch)

    # Missing proof.
    clock = MutableClock()
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = NegativeProofCache(clock=clock)
    answer = resolver.resolve("ordinary.example.", dns.rdatatype.A)
    assert answer[0].address == "192.0.2.10"
    assert udp.calls == 1

    # Disabled preserves old behavior even if a cache object exists elsewhere.
    resolver.proof_cache = None
    resolver.resolve("ordinary2.example.", dns.rdatatype.A)
    assert udp.calls == 2

    # Expired proof goes upstream.
    bundle = make_nodata_bundle(private_key, dnskey_rdata, nsec_ttl=3)
    resolver.proof_cache = bundle.cache
    resolver.resolve(QNAME, dns.rdatatype.AAAA, raise_on_no_answer=False)
    assert udp.calls == 2
    bundle.clock.advance(3)
    answer = resolver.resolve(QNAME, dns.rdatatype.AAAA)
    assert answer[0].address == "2001:db8::1"
    assert udp.calls == 3

    # NSEC3 is deliberately unsupported in v1 and therefore falls back.
    nsec3_message = dns.message.QueryMessage()
    nsec3_rrset = dns.rrset.from_text(
        "hash.example.",
        300,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC3,
        "1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr A",
    )
    nsec3_message.authority.append(nsec3_rrset)
    nsec3_cache = NegativeProofCache(clock=MutableClock())
    report = nsec3_cache.import_response(nsec3_message)
    assert report.ignored_nsec3 == 1
    resolver.proof_cache = nsec3_cache
    resolver.resolve("nsec3-name.example.", dns.rdatatype.A)
    assert udp.calls == 4


def test_resolver_falls_back_when_bitmap_evidence_is_insufficient(
    monkeypatch, fixture_cache
):
    udp = install_udp_mock(monkeypatch)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = fixture_cache.cache

    answer = resolver.resolve("alias.example.", dns.rdatatype.A)
    assert answer is not None
    assert udp.calls == 1

    resolver.resolve("foo.example.", dns.rdatatype.A)
    assert udp.calls == 2


def test_resolver_caps_original_signed_response_and_old_cache_life(
    monkeypatch, private_key, dnskey_rdata
):
    bundle = make_nodata_bundle(private_key, dnskey_rdata, nsec_ttl=7, minimum=300)
    fresh_cache = NegativeProofCache(
        {ZONE: dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)},
        clock=bundle.clock,
    )
    udp = install_udp_mock(monkeypatch, lambda request: bundle.message)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = fresh_cache
    resolver.cache = dns.resolver.Cache()

    answer = resolver.resolve(QNAME, dns.rdatatype.AAAA, raise_on_no_answer=False)
    assert udp.calls == 1
    assert answer is not None
    assert answer.proof_expiration == bundle.expiry
    assert answer.chaining_result.minimum_ttl == 7
    assert answer.response.resolve_chaining().minimum_ttl == 7
    assert len(fresh_cache) == 1  # One NSEC proof; SOA is metadata.

    key = (QNAME, dns.rdatatype.AAAA, dns.rdataclass.IN)
    assert resolver.cache.get(key) is answer
    bundle.clock.advance(7)
    assert resolver.cache.get(key) is None


def test_import_wire_interface(private_key, dnskey_rdata):
    bundle = make_nodata_bundle(private_key, dnskey_rdata)
    wire = bundle.message.to_wire()
    parsed = dns.message.from_wire(wire)
    cache = NegativeProofCache(
        {ZONE: dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)},
        clock=MutableClock(),
    )
    report = cache.import_wire(wire)
    assert report.accepted_nsec == 1
    assert report.accepted_soa == 1
    assert cache.lookup(QNAME, dns.rdatatype.AAAA) is not None
    assert parsed.to_wire()


# ---------------------------------------------------------------------------
# Requirement 7: 10k proofs and sublinear indexed retrieval.
# ---------------------------------------------------------------------------


def test_ten_thousand_nsec_lookup_does_not_scan_all(private_key, dnskey_rdata):
    clock = MutableClock(NOW)
    key_rrset = dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)
    cache = NegativeProofCache({ZONE: key_rrset}, clock=clock)

    message = dns.message.QueryMessage()
    message.flags = dns.flags.QR | dns.flags.AA
    soa = dns.rrset.from_text(
        ZONE,
        3600,
        dns.rdataclass.IN,
        dns.rdatatype.SOA,
        "ns1.example. admin.example. 1 7200 3600 1209600 3600",
    )
    message.authority.append(soa)
    message.authority.append(
        sign_rrset(soa, private_key, dnskey_rdata, expiration=NOW + 10 * 86_400)
    )

    apex_nsec = dns.rrset.from_text(
        ZONE,
        3600,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        "host00000.example. NS SOA NSEC RRSIG DNSKEY",
    )
    message.authority.extend(
        [
            apex_nsec,
            sign_rrset(apex_nsec, private_key, dnskey_rdata, NOW + 10 * 86_400),
        ]
    )

    count = 10_000
    for i in range(count):
        owner = f"host{i:05d}.example."
        next_owner = f"host{i + 1:05d}.example." if i + 1 < count else "example."
        nsec = dns.rrset.from_text(
            owner,
            3600,
            dns.rdataclass.IN,
            dns.rdatatype.NSEC,
            f"{next_owner} A NSEC RRSIG",
        )
        message.authority.extend(
            [
                nsec,
                sign_rrset(nsec, private_key, dnskey_rdata, NOW + 10 * 86_400),
            ]
        )

    report = cache.import_response(message)
    assert report.accepted_nsec == count + 1
    assert len(cache) == count + 1

    qname = dns.name.from_text("host05000zzz.example.")
    before = cache.access_count
    decision = cache.lookup(qname, dns.rdatatype.A)
    accessed = cache.access_count - before

    assert decision is not None
    assert decision.kind == "nxdomain"
    # Three predecessor searches; each is O(log N), not an O(N) traversal.
    assert 0 < cache.last_index_probes < 80
    assert cache.last_records_examined <= 6
    assert cache.last_ancestor_checks <= 4
    assert 0 < accessed < 100
    assert cache.last_access_count == accessed

    # Expiration cleanup uses the lifetime heap and then compacts owner index.
    removed = cache.cleanup_expired(NOW + 11 * 86_400)
    assert removed == count + 1
    assert len(cache) == 0
