# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for incremental, transaction-integrated DNSSEC signing.

These tests exercise the optional ``signing_policy`` argument of zone
write transactions (``dns.dnssec.SigningPolicy``) and the incremental
signer ``dns.dnssec.sign_txn()``.  They cover:

1. optional signing on a write transaction, preserving unsigned semantics;
2. NSEC chain / type-bitmap maintenance for head, middle and tail changes
   and the removal of ghost names;
3. delegation (authoritative boundary) changes;
4. the coupling of zone transactions, signing and versioned-zone publishing;
5. atomic failure when signing raises after partial signatures exist;
6. byte-for-byte RRSIG reuse and its expiration / content / TTL conditions;
7. a 10k-record zone where a single-record change needs very few sign calls;
8. the "which signatures need updating" logic (covered by the rest).
"""

import unittest

import dns.dnssec
import dns.name
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.tokenizer
import dns.versioned
import dns.zone
import dns.zonefile

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
except ImportError:  # pragma: no cover
    ed25519 = None

from dns.rdtypes.dnskeybase import Flag

# Same shape as the test_zone_sans_nsec fixture in test_dnssec.py, including
# a non-apex delegation (sub.example.) with DS and glue.
FIXTURE_ZONE = """
example. 3600 IN SOA foo.example. bar.example. 1 2 3 4 5
example. 3600 IN NS ns1.example.
example. 3600 IN NS ns2.example.
bar.foo.example. 3600 IN MX 0 blaz.foo.example.
ns1.example. 3600 IN A 10.0.0.1
ns2.example. 3600 IN A 10.0.0.2
sub.example. 3600 IN NS ns1.example.
sub.example. 3600 IN NS ns2.example.
sub.example. 3600 IN NS ns3.sub.example.
sub.example. 3600 IN DS 12345 13 2 0100D208742A23024DF3C8827DFF3EB3E25126E9B72850E99D6055E18913CB2F
sub.sub.example. 3600 IN NS ns3.sub.example.
ns3.sub.example. 3600 IN A 10.0.0.3
"""

NOW = 1_000_000
LIFETIME = 3600


def _make_key(flags=Flag.ZONE):
    private = ed25519.Ed25519PrivateKey.generate()
    dnskey = dns.dnssec.make_dnskey(
        public_key=private.public_key(),
        algorithm=dns.dnssec.Algorithm.ED25519,
        flags=flags,
    )
    return private, dnskey


def _make_policy(**kwargs):
    private, dnskey = _make_key()
    kwargs.setdefault("lifetime", LIFETIME)
    kwargs.setdefault("now", NOW)
    return dns.dnssec.SigningPolicy(keys=[(private, dnskey)], **kwargs), private, dnskey


def _rel(zone, text):
    return dns.name.from_text(text).relativize(zone.origin)


class CountingSigner:
    """Wraps a policy's real RRset signer and counts invocations."""

    def __init__(self, policy, zone, fail_after=None):
        self._inner = policy.make_rrset_signer(zone)
        self.count = 0
        self.calls = []
        self.fail_after = fail_after

    def __call__(self, txn, rrset):
        self.count += 1
        self.calls.append((rrset.name, rrset.rdtype))
        self._inner(txn, rrset)  # the signature is really generated first
        if self.fail_after is not None and self.count == self.fail_after:
            raise RuntimeError("injected signing failure")


class InjectedSigningError(RuntimeError):
    pass


@unittest.skipUnless(
    ed25519 is not None and dns.dnssec._have_pyca,
    "Python Cryptography cannot be imported",
)
class IncrementalSigningTestCase(unittest.TestCase):
    def setUp(self):
        self.policy, self.private, self.dnskey = _make_policy()

    def _new_signed_zone(self, zone_factory=dns.zone.Zone, relativize=True):
        zone = dns.zone.from_text(
            FIXTURE_ZONE, "example.", zone_factory=zone_factory, relativize=relativize
        )
        if zone_factory is dns.versioned.Zone:
            # from_text builds a plain Zone; load into a versioned one.
            versioned = dns.versioned.Zone("example.", relativize=relativize)
            with versioned.writer(True) as txn:
                for name, rdataset in zone.iterate_rdatasets():
                    txn.add(name, rdataset)
            zone = versioned
        with zone.writer(signing_policy=self.policy):
            pass
        return zone

    def _delegation_info(self, zone):
        """Return (delegation points, names strictly under a delegation).

        A delegation point is a non-apex name that still has an NS RRset.
        """
        delegations = set()
        for name, node in zone.nodes.items():
            if name == dns.name.empty or name == zone.origin:
                continue
            if node.get_rdataset(zone.rdclass, dns.rdatatype.NS) is not None:
                delegations.add(name)
        under = set()
        for name in zone.nodes:
            for delegation in delegations:
                if name != delegation and name.is_subdomain(delegation):
                    under.add(name)
        return delegations, under

    def _validate_all(self, zone, now=NOW + 100, dnskey=None):
        dnskey = dnskey or self.dnskey
        key_rrset = dns.rrset.from_rdata(zone.origin, 3600, dnskey)
        keys = {zone.origin: key_rrset}
        delegations, under = self._delegation_info(zone)
        checked = 0
        for name, node in zone.nodes.items():
            at_delegation = name in delegations
            below_boundary = name in under
            covered = {
                r.covers for r in node.rdatasets if r.rdtype == dns.rdatatype.RRSIG
            }
            for rds in node.rdatasets:
                if rds.rdtype != dns.rdatatype.RRSIG:
                    continue
                data = node.get_rdataset(zone.rdclass, rds.covers)
                self.assertIsNotNone(data, (name, rds.covers))
                dns.dnssec.validate(
                    (name, data),
                    (name, rds),
                    keys,
                    origin=zone.origin,
                    now=now,
                )
                checked += 1
            if at_delegation:
                # NS is never signed at a delegation point; a DS if present
                # is signed, and the NSEC always is.
                self.assertNotIn(dns.rdatatype.NS, covered)
                self.assertIn(dns.rdatatype.NSEC, covered)
                if node.get_rdataset(zone.rdclass, dns.rdatatype.DS) is not None:
                    self.assertIn(dns.rdatatype.DS, covered)
            if below_boundary:
                # only the NSEC chain is maintained beneath a delegation
                self.assertEqual(covered, {dns.rdatatype.NSEC}, name)
        self.assertGreater(checked, 0)
        return checked

    def _assert_node_fully_signed(self, zone, name, node):
        """Every authoritative (non-delegation, non-DNSSEC) type is signed."""
        delegations, under = self._delegation_info(zone)
        at_delegation = name in delegations
        below_boundary = name in under
        present = {r.rdtype for r in node.rdatasets}
        covered = {r.covers for r in node.rdatasets if r.rdtype == dns.rdatatype.RRSIG}
        self.assertIn(dns.rdatatype.NSEC, present)
        self.assertIn(dns.rdatatype.NSEC, covered)
        for rdtype in present:
            if rdtype in (dns.rdatatype.RRSIG, dns.rdatatype.NSEC):
                continue
            if at_delegation and rdtype != dns.rdatatype.DS:
                self.assertNotIn(rdtype, covered)
            elif below_boundary:
                self.assertNotIn(rdtype, covered)
            else:
                self.assertIn(rdtype, covered, (name, rdtype))

    def _rrsig_bytes(self, zone):
        out = {}
        for name, node in zone.nodes.items():
            for rds in node.rdatasets:
                if rds.rdtype == dns.rdatatype.RRSIG:
                    out[(name, rds.covers)] = [r.signature for r in rds]
        return out

    # ---- requirement 1 ----------------------------------------------------

    def test_unsigned_writer_keeps_original_semantics(self):
        zone = dns.zone.from_text(FIXTURE_ZONE, "example.")
        with zone.writer() as txn:
            txn.add(
                _rel(zone, "new.example."),
                300,
                dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.4.4.4"),
            )
        types = {rds.rdtype for _, rds in zone.iterate_rdatasets()}
        self.assertNotIn(dns.rdatatype.RRSIG, types)
        self.assertNotIn(dns.rdatatype.NSEC, types)

    def test_signed_commit_produces_fully_signed_zone(self):
        zone = self._new_signed_zone()
        # every authoritative rdataset has a covering RRSIG, and every name
        # an NSEC (delegation points only sign DS, by RFC 4035)
        for name, node in zone.nodes.items():
            self._assert_node_fully_signed(zone, name, node)
        # cryptographic verification of every signature
        self._validate_all(zone)

    def test_signed_commit_works_absolute_zone(self):
        zone = self._new_signed_zone(relativize=False)
        self._validate_all(zone)

    # ---- requirement 2: NSEC chain and ghost names ------------------------

    def _check_chain(self, zone):
        names = sorted(zone.nodes)
        for i, name in enumerate(names):
            nsec = zone.nodes[name].get_rdataset(zone.rdclass, dns.rdatatype.NSEC)
            self.assertIsNotNone(nsec, name)
            expected = names[i + 1] if i + 1 < len(names) else dns.name.empty
            self.assertEqual(nsec[0].next.relativize(zone.origin), expected)
            bitmap = set()
            for base, bitmap_bytes in nsec[0].windows:
                for j, byte in enumerate(bitmap_bytes):
                    for bit in range(8):
                        if byte & (0x80 >> bit):
                            bitmap.add(base * 256 + j * 8 + bit)
            actual = {r.rdtype for r in zone.nodes[name].rdatasets}
            self.assertTrue(actual <= bitmap, (name, actual, bitmap))

    def test_nsec_head_insertion(self):
        zone = self._new_signed_zone()
        aaa = _rel(zone, "aaa.example.")
        with zone.writer(signing_policy=self.policy) as txn:
            txn.add(
                aaa,
                3600,
                dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.1.1.1"),
            )
        self._check_chain(zone)
        apex_nsec = zone.nodes[dns.name.empty].get_rdataset(
            zone.rdclass, dns.rdatatype.NSEC
        )
        self.assertEqual(apex_nsec[0].next.relativize(zone.origin), aaa)
        self._validate_all(zone)

    def test_nsec_middle_deletion(self):
        zone = self._new_signed_zone()
        ns1 = _rel(zone, "ns1.example.")
        predecessor = _rel(zone, "bar.foo.example.")
        successor = _rel(zone, "ns2.example.")
        with zone.writer(signing_policy=self.policy) as txn:
            txn.delete(ns1)
        self.assertNotIn(ns1, zone.nodes)  # no ghost node
        self._check_chain(zone)
        nsec = zone.nodes[predecessor].get_rdataset(zone.rdclass, dns.rdatatype.NSEC)
        self.assertEqual(nsec[0].next.relativize(zone.origin), successor)
        self._validate_all(zone)

    def test_delete_last_record_removes_ghost_name(self):
        zone = self._new_signed_zone()
        # ns1 has only an A plus its NSEC/RRSIG
        ns1 = _rel(zone, "ns1.example.")
        with zone.writer(signing_policy=self.policy) as txn:
            txn.delete(ns1, dns.rdatatype.A)
        self.assertNotIn(ns1, zone.nodes)
        self._check_chain(zone)
        self._validate_all(zone)

    def test_type_bitmap_updated_on_type_add(self):
        zone = self._new_signed_zone()
        ns1 = _rel(zone, "ns1.example.")
        with zone.writer(signing_policy=self.policy) as txn:
            txn.add(
                ns1,
                3600,
                dns.rdata.from_text(
                    dns.rdataclass.IN, dns.rdatatype.AAAA, "2001:db8::1"
                ),
            )
        self._check_chain(zone)
        node = zone.nodes[ns1]
        nsec = node.get_rdataset(zone.rdclass, dns.rdatatype.NSEC)
        bitmap = set()
        for base, bitmap_bytes in nsec[0].windows:
            for j, byte in enumerate(bitmap_bytes):
                for bit in range(8):
                    if byte & (0x80 >> bit):
                        bitmap.add(base * 256 + j * 8 + bit)
        self.assertIn(dns.rdatatype.AAAA, bitmap)
        self.assertIsNotNone(
            node.get_rdataset(zone.rdclass, dns.rdatatype.RRSIG, dns.rdatatype.AAAA)
        )
        self._validate_all(zone)

    # ---- requirement 3: delegation boundary --------------------------------

    def test_delegation_point_signs_only_ds(self):
        zone = self._new_signed_zone()
        sub = _rel(zone, "sub.example.")
        ns3 = _rel(zone, "ns3.sub.example.")
        subsub = _rel(zone, "sub.sub.example.")

        def covers(name):
            node = zone.nodes.get(name)
            if node is None:
                return set()
            return {r.covers for r in node.rdatasets if r.rdtype == dns.rdatatype.RRSIG}

        self.assertIn(dns.rdatatype.DS, covers(sub))
        self.assertNotIn(dns.rdatatype.NS, covers(sub))
        # glue below the delegation is unsigned but NSEC-covered
        self.assertNotIn(dns.rdatatype.A, covers(ns3))
        self.assertEqual(covers(ns3), {dns.rdatatype.NSEC})
        self.assertEqual(covers(subsub), {dns.rdatatype.NSEC})

    def test_removing_and_recreating_delegation_moves_boundary(self):
        zone = self._new_signed_zone()
        sub = _rel(zone, "sub.example.")
        subsub = _rel(zone, "sub.sub.example.")
        ns3 = _rel(zone, "ns3.sub.example.")

        def covers(name):
            node = zone.nodes.get(name)
            if node is None:
                return set()
            return {r.covers for r in node.rdatasets if r.rdtype == dns.rdatatype.RRSIG}

        # Remove the sub delegation (its NS); glue A returns to authority.
        with zone.writer(signing_policy=self.policy) as txn:
            txn.delete(sub, dns.rdatatype.NS)
        self.assertIn(dns.rdatatype.DS, covers(sub))
        self.assertIn(dns.rdatatype.A, covers(ns3))
        # sub.sub still has its own NS so it remains a delegation point.
        self.assertNotIn(dns.rdatatype.NS, covers(subsub))
        self._check_chain(zone)
        self._validate_all(zone)

        # Re-create the sub delegation: child data goes unsigned again but
        # the plain records (glue / NS) are retained.
        with zone.writer(signing_policy=self.policy) as txn:
            for target in ("ns1.example.", "ns2.example.", "ns3.sub.example."):
                txn.add(
                    sub,
                    3600,
                    dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, target),
                )
        self.assertNotIn(dns.rdatatype.NS, covers(sub))
        self.assertIn(dns.rdatatype.DS, covers(sub))
        self.assertNotIn(dns.rdatatype.A, covers(ns3))
        self.assertIsNotNone(
            zone.nodes[ns3].get_rdataset(zone.rdclass, dns.rdatatype.A)
        )
        self.assertIsNotNone(
            zone.nodes[subsub].get_rdataset(zone.rdclass, dns.rdatatype.NS)
        )
        self._check_chain(zone)
        self._validate_all(zone)

    # ---- requirement 4: versioned publishing and reader views --------------

    def test_versioned_atomic_publish_and_reader_views(self):
        zone = self._new_signed_zone(zone_factory=dns.versioned.Zone)
        ns1 = _rel(zone, "ns1.example.")
        old_reader = zone.reader()
        old_value = old_reader.get(ns1, dns.rdatatype.A)[0].address
        with zone.writer(signing_policy=self.policy) as txn:
            txn.replace(
                ns1,
                dns.rdataset.from_text(zone.rdclass, dns.rdatatype.A, 3600, "10.9.9.9"),
            )
        new_reader = zone.reader()
        # old reader is pinned to the old view
        self.assertEqual(old_reader.get(ns1, dns.rdatatype.A)[0].address, old_value)
        self.assertEqual(new_reader.get(ns1, dns.rdatatype.A)[0].address, "10.9.9.9")
        # new version is complete: every authoritative type is signed and
        # every name is NSEC-covered
        for name, node in new_reader.version.nodes.items():
            self._assert_node_fully_signed(zone, name, node)
        old_reader.rollback()
        new_reader.rollback()

    # ---- requirement 5: signing failure atomicity --------------------------

    def test_signing_failure_aborts_commit_and_preserves_version(self):
        zone = self._new_signed_zone(zone_factory=dns.versioned.Zone)
        ns2 = _rel(zone, "ns2.example.")
        before_text = zone.to_text()
        before_ids = [v.id for v in zone._versions]

        counter = CountingSigner(self.policy, zone, fail_after=1)
        self.policy.rrset_signer = counter
        try:
            with self.assertRaises(RuntimeError):
                with zone.writer(signing_policy=self.policy) as txn:
                    txn.replace(
                        ns2,
                        dns.rdataset.from_text(
                            zone.rdclass, dns.rdatatype.A, 3600, "10.8.8.8"
                        ),
                    )
        finally:
            self.policy.rrset_signer = None

        # nothing was published
        self.assertEqual([v.id for v in zone._versions], before_ids)
        self.assertEqual(zone.to_text(), before_text)
        self.assertEqual(
            zone.nodes[ns2].get_rdataset(zone.rdclass, dns.rdatatype.A)[0].address,
            "10.0.0.2",
        )

        # the write slot was released: a later writer succeeds and signs
        with zone.writer(signing_policy=self.policy) as txn:
            txn.replace(
                ns2,
                dns.rdataset.from_text(zone.rdclass, dns.rdatatype.A, 3600, "10.7.7.7"),
            )
        self.assertEqual(
            zone.nodes[ns2].get_rdataset(zone.rdclass, dns.rdatatype.A)[0].address,
            "10.7.7.7",
        )
        self._validate_all(zone)

    def test_user_exception_rolls_back_without_publishing(self):
        zone = self._new_signed_zone(zone_factory=dns.versioned.Zone)
        ns3 = _rel(zone, "ns3.sub.example.")
        before = zone.to_text()
        with self.assertRaises(ValueError):
            with zone.writer(signing_policy=self.policy) as txn:
                txn.replace(
                    ns3,
                    dns.rdataset.from_text(
                        zone.rdclass, dns.rdatatype.A, 3600, "10.6.6.6"
                    ),
                )
                raise ValueError("boom")
        self.assertEqual(zone.to_text(), before)

    # ---- requirement 6: RRSIG reuse rules ----------------------------------

    def test_unchanged_rrset_keeps_rrsig_bytes(self):
        zone = self._new_signed_zone()
        before = self._rrsig_bytes(zone)
        with zone.writer(signing_policy=self.policy):
            pass  # no data changes
        self.assertEqual(self._rrsig_bytes(zone), before)

    def test_content_change_resigns_only_affected_rrset(self):
        zone = self._new_signed_zone()
        before = self._rrsig_bytes(zone)
        ns1 = _rel(zone, "ns1.example.")
        ns2 = _rel(zone, "ns2.example.")
        counter = CountingSigner(self.policy, zone)
        self.policy.rrset_signer = counter
        try:
            with zone.writer(signing_policy=self.policy) as txn:
                txn.replace(
                    ns1,
                    dns.rdataset.from_text(
                        zone.rdclass, dns.rdatatype.A, 3600, "10.0.0.9"
                    ),
                )
        finally:
            self.policy.rrset_signer = None
        after = self._rrsig_bytes(zone)
        # exactly one RRset signing call (no NSEC change for a value edit)
        self.assertEqual(counter.count, 1)
        self.assertEqual(counter.calls, [(ns1, dns.rdatatype.A)])
        self.assertNotEqual(
            after[(ns1, dns.rdatatype.A)], before[(ns1, dns.rdatatype.A)]
        )
        # untouched RRset keeps identical bytes
        self.assertEqual(after[(ns2, dns.rdatatype.A)], before[(ns2, dns.rdatatype.A)])
        self._validate_all(zone)

    def test_ttl_change_forces_resign(self):
        zone = self._new_signed_zone()
        before = self._rrsig_bytes(zone)
        ns2 = _rel(zone, "ns2.example.")
        with zone.writer(signing_policy=self.policy) as txn:
            txn.replace(
                ns2,
                dns.rdataset.from_text(zone.rdclass, dns.rdatatype.A, 1800, "10.0.0.2"),
            )
        self.assertNotEqual(
            self._rrsig_bytes(zone)[(ns2, dns.rdatatype.A)],
            before[(ns2, dns.rdatatype.A)],
        )
        self._validate_all(zone)

    def test_expiration_boundary_governs_reuse(self):
        # Fixed inception/expiration; only the controllable "now" moves.
        private, dnskey = _make_key()
        policy = dns.dnssec.SigningPolicy(
            keys=[(private, dnskey)],
            inception=1000,
            expiration=1100,
            now=1000,
        )
        zone = dns.zone.from_text(FIXTURE_ZONE, "example.")
        with zone.writer(signing_policy=policy):
            pass
        before = self._rrsig_bytes(zone)
        self._validate_all(zone, now=1050, dnskey=dnskey)

        # inside the window: reuse, zero sign calls, identical bytes
        counter = CountingSigner(policy, zone)
        policy.rrset_signer = counter
        policy.now = 1099
        with zone.writer(signing_policy=policy):
            pass
        self.assertEqual(counter.count, 0)
        self.assertEqual(self._rrsig_bytes(zone), before)
        self._validate_all(zone, now=1099, dnskey=dnskey)

        # at expiration (now == expiration): reuse is refused and every
        # signature is regenerated.
        counter2 = CountingSigner(policy, zone)
        policy.rrset_signer = counter2
        policy.now = 1100
        with zone.writer(signing_policy=policy):
            pass
        self.assertGreater(counter2.count, 0)
        policy.rrset_signer = None

        # A fresh policy whose window is in the future then produces
        # signatures that validate, proving the re-sign path is sound.
        fresh = dns.dnssec.SigningPolicy(
            keys=[(private, dnskey)],
            inception=2000,
            expiration=2100,
            now=2000,
        )
        with zone.writer(signing_policy=fresh):
            pass
        self._validate_all(zone, now=2050, dnskey=dnskey)

    def test_different_validity_window_forces_resign(self):
        zone = self._new_signed_zone()
        before = self._rrsig_bytes(zone)
        private = self.private
        dnskey = self.dnskey
        other = dns.dnssec.SigningPolicy(
            keys=[(private, dnskey)], inception=NOW, expiration=NOW + 7200, now=NOW
        )
        with zone.writer(signing_policy=other):
            pass
        self.assertNotEqual(self._rrsig_bytes(zone), before)
        self._validate_all(zone, now=NOW + 100)

    # ---- requirement 7: 10k-record scale -----------------------------------

    def test_single_change_in_ten_thousand_record_zone(self):
        n = 10_000
        lines = [
            "example. 3600 IN SOA foo.example. bar.example. 1 2 3 4 5",
            "example. 3600 IN NS ns1.example.",
            "ns1.example. 3600 IN A 10.0.0.1",
            "sub.example. 3600 IN DS 12345 13 2 "
            "0100D208742A23024DF3C8827DFF3EB3E25126E9B72850E99D6055E18913CB2F",
        ]
        for i in range(n):
            lines.append(f"h{i:05d}.example. 3600 IN A 10.1.{i // 256}.{i % 256}")
        zone = dns.zone.from_text("\n".join(lines), "example.")

        first = CountingSigner(self.policy, zone)
        self.policy.rrset_signer = first
        with zone.writer(signing_policy=self.policy):
            pass
        self.policy.rrset_signer = None
        self.assertGreater(first.count, n)

        target = _rel(zone, "h05000.example.")
        second = CountingSigner(self.policy, zone)
        self.policy.rrset_signer = second
        try:
            with zone.writer(signing_policy=self.policy) as txn:
                txn.replace(
                    target,
                    dns.rdataset.from_text(
                        zone.rdclass, dns.rdatatype.A, 3600, "192.0.2.77"
                    ),
                )
        finally:
            self.policy.rrset_signer = None
        # The headline bound: no more than eight RRset signing calls; in
        # practice a single value change needs only one.
        self.assertLessEqual(second.count, 8)
        self.assertEqual(
            zone.nodes[target].get_rdataset(zone.rdclass, dns.rdatatype.A)[0].address,
            "192.0.2.77",
        )
        # cryptographically verify the changed RRset and an untouched one
        key_rrset = dns.rrset.from_rdata(zone.origin, 3600, self.dnskey)
        for label in ("h05000.example.", "h00001.example."):
            name = _rel(zone, label)
            node = zone.nodes[name]
            data = node.get_rdataset(zone.rdclass, dns.rdatatype.A)
            sig = node.get_rdataset(zone.rdclass, dns.rdatatype.RRSIG, dns.rdatatype.A)
            dns.dnssec.validate(
                (name, data),
                (name, sig),
                {zone.origin: key_rrset},
                origin=zone.origin,
                now=NOW + 100,
            )

    # ---- additional edge cases --------------------------------------------

    def test_replacement_writer_signs_fresh_content(self):
        zone = dns.zone.Zone("example.")
        replacement_text = (
            "example. 3600 IN SOA foo.example. bar.example. 2 2 3 4 5\n"
            "example. 3600 IN NS ns1.example.\n"
            "new.example. 3600 IN A 172.16.0.1\n"
        )
        with zone.writer(True, signing_policy=self.policy) as txn:
            dns.zonefile.Reader(
                dns.tokenizer.Tokenizer(replacement_text), zone.rdclass, txn
            ).read()
        self.assertIn(_rel(zone, "new.example."), zone.nodes)
        for name, node in zone.nodes.items():
            self._assert_node_fully_signed(zone, name, node)
        self._validate_all(zone)

    def test_key_rotation_replaces_every_signature(self):
        zone = self._new_signed_zone()
        old_tags = {
            r.key_tag
            for _, rds in zone.iterate_rdatasets()
            if rds.rdtype == dns.rdatatype.RRSIG
            for r in rds
        }
        new_private, new_dnskey = _make_key()
        new_policy = dns.dnssec.SigningPolicy(
            keys=[(new_private, new_dnskey)], lifetime=LIFETIME, now=NOW
        )
        with zone.writer(signing_policy=new_policy):
            pass
        new_tags = {
            r.key_tag
            for _, rds in zone.iterate_rdatasets()
            if rds.rdtype == dns.rdatatype.RRSIG
            for r in rds
        }
        self.assertTrue(old_tags.isdisjoint(new_tags))
        self.assertEqual(new_tags, {dns.dnssec.key_id(new_dnskey)})
        self._validate_all(zone, dnskey=new_dnskey)

    def test_ksk_zsk_split_roles(self):
        ksk_private, ksk_dnskey = _make_key(flags=Flag.ZONE | Flag.SEP)
        zsk_private, zsk_dnskey = _make_key(flags=Flag.ZONE)
        policy = dns.dnssec.SigningPolicy(
            keys=[(ksk_private, ksk_dnskey), (zsk_private, zsk_dnskey)],
            lifetime=LIFETIME,
            now=NOW,
        )
        zone = dns.zone.from_text(FIXTURE_ZONE, "example.")
        with zone.writer(signing_policy=policy):
            pass
        apex = zone.nodes[dns.name.empty]

        def tags(covers):
            rds = apex.get_rdataset(zone.rdclass, dns.rdatatype.RRSIG, covers)
            return {r.key_tag for r in rds}

        # DNSKEY is signed by the KSK only; SOA and NS by the ZSK only.
        self.assertEqual(tags(dns.rdatatype.DNSKEY), {dns.dnssec.key_id(ksk_dnskey)})
        self.assertEqual(tags(dns.rdatatype.SOA), {dns.dnssec.key_id(zsk_dnskey)})
        self.assertEqual(tags(dns.rdatatype.NS), {dns.dnssec.key_id(zsk_dnskey)})
        # Validate with both keys present; each RRSIG finds its signer.
        key_rrset = dns.rrset.from_rdata(zone.origin, 3600, ksk_dnskey, zsk_dnskey)
        for name, node in zone.nodes.items():
            for rds in node.rdatasets:
                if rds.rdtype != dns.rdatatype.RRSIG:
                    continue
                data = node.get_rdataset(zone.rdclass, rds.covers)
                dns.dnssec.validate(
                    (name, data),
                    (name, rds),
                    {zone.origin: key_rrset},
                    origin=zone.origin,
                    now=NOW + 100,
                )

    def test_per_type_deletion_keeps_sibling_signature_bytes(self):
        # A node with both an A and an MX: delete the MX only.
        zone = self._new_signed_zone()
        ns1 = _rel(zone, "ns1.example.")
        with zone.writer(signing_policy=self.policy) as txn:
            txn.add(
                ns1,
                3600,
                dns.rdata.from_text(
                    dns.rdataclass.IN, dns.rdatatype.MX, "10 mail.example."
                ),
            )
        a_sig_before = list(
            zone.nodes[ns1].get_rdataset(
                zone.rdclass, dns.rdatatype.RRSIG, dns.rdatatype.A
            )
        )
        with zone.writer(signing_policy=self.policy) as txn:
            txn.delete(ns1, dns.rdatatype.MX)
        node = zone.nodes[ns1]
        # MX data and its RRSIG are gone; the node survives via its A.
        self.assertIsNone(node.get_rdataset(zone.rdclass, dns.rdatatype.MX))
        self.assertIsNone(
            node.get_rdataset(zone.rdclass, dns.rdatatype.RRSIG, dns.rdatatype.MX)
        )
        a_sig_after = list(
            node.get_rdataset(zone.rdclass, dns.rdatatype.RRSIG, dns.rdatatype.A)
        )
        self.assertEqual(
            [r.signature for r in a_sig_before],
            [r.signature for r in a_sig_after],
        )
        self._check_chain(zone)
        self._validate_all(zone)


if __name__ == "__main__":
    unittest.main()
