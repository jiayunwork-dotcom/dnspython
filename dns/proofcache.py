# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Cryptographically verified NSEC negative-proof cache.

This module is intentionally conservative.  An NSEC/SOA record is only used if
its RRSIG validates against one of the fixed, caller-supplied DNSKEYs for the
RRSIG's signer.  The cache understands NSEC (not NSEC3) in class IN.

Indexing and complexity
-----------------------

Each zone keeps:

* an ``owner -> NSEC proof`` dictionary for O(1) exact-owner/NODATA checks;
* a sorted list of canonical NSEC owners.  The predecessor owner for an
  interval proof is found with an O(log N) binary search;
* reference counts for names known to exist as NSEC owners/endpoints or
  ancestors of those names.  Closest-encloser, empty-non-terminal and
  delegation checks therefore cost O(depth), not O(N);
* a min-heap of proof expirations.  Lazy cleanup pops only expired entries in
  O(k log N); compacting the sorted owner list after a batch is O(N).

A correctly signed NSEC chain has disjoint canonical intervals.  Re-imports
replace the proof at the same owner.  If overlapping records from different
versions make the predecessor's declared interval miss the query name, the
cache fails closed and asks the ordinary resolver path rather than scanning
all intervals.  Memory use is O(N) proofs/RRsets plus O(N * name depth)
ancestor reference entries in the worst case.

Zone versions
-------------

Every trusted zone is versioned by the serial of its first successfully
validated SOA.  A later SOA serial ``s`` is compared to the confirmed serial
``c`` with RFC 1982 arithmetic, ``d = (s - c) mod 2**32``:

* ``d == 0``: same version; the message may supplement the zone's evidence;
* ``0 < d < 2**31``: a newer version.  The whole import must validate before
  the zone switches; once the import commits, evidence from the older version
  no longer influences NODATA/NXDOMAIN, closest-encloser, or delegation
  decisions, and answers bound to the older version stop matching in the
  plain resolver caches;
* ``d == 2**31``: incomparable;
* ``d > 2**31``: an older version.

Older and incomparable messages never update the zone's evidence or expiry.
An NSEC's version is fixed by the validated SOA in the same message for the
same zone; an NSEC without such an SOA is not imported and never takes part
in answer synthesis.  The confirmed serial is remembered even after the
evidence itself expires, so stale replays cannot roll the zone back.
"""

from __future__ import annotations

import bisect
import heapq
import threading
import time
import weakref
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

Clock = Callable[[], float]
NameLike = Union[dns.name.Name, str]
KeyLike = Union[
    dns.rrset.RRset,
    dns.rdataset.Rdataset,
    dns.rdata.Rdata,
    str,
    Sequence[Union[dns.rdata.Rdata, str]],
]


class ProofError(dns.exception.DNSException):
    """A negative proof is missing or cannot be trusted."""


def _absolute_name(
    value: NameLike, origin: Optional[dns.name.Name] = None
) -> dns.name.Name:
    if isinstance(value, str):
        name = dns.name.from_text(
            value, origin if origin is not None else dns.name.root
        )
    elif isinstance(value, dns.name.Name):
        name = value
    else:
        raise TypeError("zone name must be a name or string")
    if not name.is_absolute():
        if origin is not None:
            name = name.derelativize(origin)
        else:
            name = name.concatenate(dns.name.root)
    return name


def _bit_is_set(windows: Sequence[Tuple[int, bytes]], rdtype: int) -> bool:
    window_number = rdtype // 256
    offset = rdtype % 256
    byte_number = offset // 8
    bit = 0x80 >> (offset % 8)
    for window, bitmap in windows:
        if window != window_number:
            continue
        if byte_number < len(bitmap) and bitmap[byte_number] & bit:
            return True
        return False
    return False


def _copy_rrset(rrset: dns.rrset.RRset, ttl: Optional[int] = None) -> dns.rrset.RRset:
    return dns.rrset.from_rdata(
        rrset.name, rrset.ttl if ttl is None else ttl, *list(rrset)
    )


_SERIAL_MODULUS = 2**32
_SERIAL_HALF = 2**31


def _serial_relation(new: int, current: Optional[int]) -> str:
    """Classify SOA serial *new* against the confirmed serial *current*.

    Uses RFC 1982 serial number arithmetic: with
    ``d = (new - current) mod 2**32``, ``d == 0`` is the same version,
    ``0 < d < 2**31`` a newer version, ``d == 2**31`` is incomparable, and
    ``d > 2**31`` is an older version.  A zone with no confirmed serial yet
    reports ``"first"``.
    """

    if current is None:
        return "first"
    delta = (int(new) - int(current)) % _SERIAL_MODULUS
    if delta == 0:
        return "same"
    if delta < _SERIAL_HALF:
        return "new"
    if delta == _SERIAL_HALF:
        return "incomparable"
    return "old"


class ProofVersion:
    """Binding between an answer and the zone versions it depends on.

    Answers synthesized from proofs, or received responses bound to imported
    proofs, carry one of these tokens.  Once any recorded zone switches to a
    newer version (or the cache is flushed), :meth:`is_current` returns
    ``False`` and the plain resolver caches treat the answer as expired, so
    queries started after the switch never see stale negative answers.
    """

    __slots__ = ("_cache_ref", "_versions")

    def __init__(
        self, cache: "NegativeProofCache", versions: Mapping[dns.name.Name, int]
    ) -> None:
        self._cache_ref = weakref.ref(cache)
        self._versions = dict(versions)

    @property
    def versions(self) -> Dict[dns.name.Name, int]:
        """A snapshot of the bound ``zone -> version id`` mapping."""

        return dict(self._versions)

    def is_current(self) -> bool:
        """Return whether every bound zone is still at the recorded version."""

        cache = self._cache_ref()
        if cache is None:
            return False
        return cache._versions_current(self._versions)

    def __repr__(self) -> str:
        zones = ", ".join(
            f"{zone}@{version}" for zone, version in self._versions.items()
        )
        return f"ProofVersion({zones})"


@dataclass
class SOAProof:
    zone: dns.name.Name
    rrset: dns.rrset.RRset
    rrsig: dns.rrset.RRset
    signer: dns.name.Name
    minimum: int
    negative_ttl: int
    received_at: float
    expires_at: float
    not_before: float
    serial: int = 0
    version: int = 0

    def valid_at(self, now: float) -> bool:
        return self.not_before <= now < self.expires_at


@dataclass
class NSECProof:
    zone: dns.name.Name
    owner: dns.name.Name
    next_name: dns.name.Name
    types: Set[int]
    windows: Sequence[Tuple[int, bytes]]
    rrset: dns.rrset.RRset
    rrsig: dns.rrset.RRset
    soa: SOAProof
    received_at: float
    expires_at: float
    not_before: float
    delegation: bool
    serial: int = 0
    version: int = 0

    def valid_at(self, now: float) -> bool:
        return self.not_before <= now < self.expires_at

    def has_type(self, rdtype: dns.rdatatype.RdataType) -> bool:
        return _bit_is_set(self.windows, int(rdtype))


@dataclass
class ProofDecision:
    """A verified negative answer and its common lifetime bound."""

    kind: str  # "nxdomain" or "nodata"
    qname: dns.name.Name
    rdtype: dns.rdatatype.RdataType
    rdclass: dns.rdataclass.RdataClass
    zone: dns.name.Name
    expires_at: float
    not_before: float
    soa: SOAProof
    nsecs: List[NSECProof] = field(default_factory=list)
    closest_encloser: Optional[dns.name.Name] = None
    next_closer: Optional[dns.name.Name] = None
    wildcard: Optional[dns.name.Name] = None
    versions: Dict[dns.name.Name, int] = field(default_factory=dict)

    @property
    def rcode(self) -> dns.rcode.Rcode:
        if self.kind == "nxdomain":
            return dns.rcode.NXDOMAIN
        return dns.rcode.NOERROR

    def ttl_at(self, now: float) -> int:
        return max(0, int(self.expires_at - now))


@dataclass
class ImportReport:
    accepted_nsec: int = 0
    accepted_soa: int = 0
    ignored_nsec3: int = 0
    ignored_stale: int = 0
    ignored_no_soa: int = 0
    expires_at: Optional[float] = None
    zones: Set[dns.name.Name] = field(default_factory=set)
    switched: Set[dns.name.Name] = field(default_factory=set)
    stale: Set[dns.name.Name] = field(default_factory=set)
    versions: Dict[dns.name.Name, int] = field(default_factory=dict)


class _ZoneIndex:
    def __init__(self, zone: dns.name.Name) -> None:
        self.zone = zone
        self.by_owner: Dict[dns.name.Name, List[NSECProof]] = {}
        self.owners: List[dns.name.Name] = []
        self.known_counts: Dict[dns.name.Name, int] = {}
        self.cut_counts: Dict[dns.name.Name, int] = {}
        self.soa: Optional[SOAProof] = None
        # The confirmed SOA serial and the cache-wide version id.  Both
        # survive evidence expiry so stale replays stay rejected.
        self.soa_serial: Optional[int] = None
        self.version_id: int = 0
        self.probes = 0
        self.records_examined = 0

    def clear_evidence(self) -> None:
        # Drop every NSEC-derived fact.  Called when the zone switches to a
        # newer version so old proofs can no longer influence decisions.
        self.by_owner.clear()
        self.owners.clear()
        self.known_counts.clear()
        self.cut_counts.clear()

    def add_known(self, name: dns.name.Name) -> None:
        current = name
        while True:
            self.known_counts[current] = self.known_counts.get(current, 0) + 1
            if current == self.zone:
                break
            try:
                current = current.parent()
            except dns.name.NoParent:
                break

    def remove_known(self, name: dns.name.Name) -> None:
        current = name
        while True:
            count = self.known_counts.get(current, 0)
            if count <= 1:
                self.known_counts.pop(current, None)
            else:
                self.known_counts[current] = count - 1
            if current == self.zone:
                break
            try:
                current = current.parent()
            except dns.name.NoParent:
                break

    def replace_owner(self, owner: dns.name.Name, proofs: List[NSECProof]) -> None:
        old = self.by_owner.get(owner, [])
        for proof in old:
            self.remove_known(proof.owner)
            self.remove_known(proof.next_name)
            if proof.delegation:
                count = self.cut_counts.get(owner, 0)
                if count <= 1:
                    self.cut_counts.pop(owner, None)
                else:
                    self.cut_counts[owner] = count - 1
        if owner not in self.by_owner:
            bisect.insort(self.owners, owner)
        self.by_owner[owner] = proofs
        for proof in proofs:
            self.add_known(proof.owner)
            self.add_known(proof.next_name)
            if proof.delegation:
                self.cut_counts[owner] = self.cut_counts.get(owner, 0) + 1

    def delete_owner_proof(self, proof: NSECProof) -> None:
        proofs = self.by_owner.get(proof.owner)
        if not proofs:
            return
        try:
            proofs.remove(proof)
        except ValueError:
            return
        self.remove_known(proof.owner)
        self.remove_known(proof.next_name)
        if proof.delegation:
            count = self.cut_counts.get(proof.owner, 0)
            if count <= 1:
                self.cut_counts.pop(proof.owner, None)
            else:
                self.cut_counts[proof.owner] = count - 1
        if not proofs:
            del self.by_owner[proof.owner]

    def compact_owners(self) -> None:
        # Cleanup is allowed to pay O(n); ordinary lookup never does this.
        self.owners = [owner for owner in self.owners if owner in self.by_owner]

    def predecessor(
        self, qname: dns.name.Name, counter: "NegativeProofCache"
    ) -> Optional[dns.name.Name]:
        owners = self.owners
        lo = 0
        hi = len(owners)
        while lo < hi:
            mid = (lo + hi) // 2
            self.probes += 1
            counter.index_probes += 1
            counter.last_index_probes += 1
            if owners[mid] < qname:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        return owners[lo - 1]


def _in_open_interval(
    qname: dns.name.Name, owner: dns.name.Name, next_name: dns.name.Name
) -> bool:
    if owner == next_name:
        # A one-name cyclic chain covers every other name in the zone.
        return qname != owner
    if owner < next_name:
        return owner < qname < next_name
    # Wrapping NSEC: (owner, zone apex] cyclically becomes qname > owner
    # for ordinary in-zone query names.  Include the general other arm too.
    return qname > owner or qname < next_name


class NegativeProofCache:
    """A thread-safe index of verified IN NSEC negative proofs.

    Parameters
    ----------
    trusted_keys:
        Mapping of absolute zone names to trusted DNSKEY RRsets / lists.
        Trust is fixed and explicit; DS chains and the message AD bit are not
        used.
    clock:
        Zero-argument callable returning current time in seconds.  Tests can
        supply a manually advanced clock.
    """

    def __init__(
        self,
        trusted_keys: Optional[Mapping[NameLike, KeyLike]] = None,
        clock: Optional[Clock] = None,
        *,
        keys: Optional[Mapping[NameLike, KeyLike]] = None,
        cleaning_interval: float = 300.0,
        time_func: Optional[Clock] = None,
        time_function: Optional[Clock] = None,
        now: Optional[Clock] = None,
        **options: Any,
    ) -> None:
        if trusted_keys is None:
            trusted_keys = keys
        if trusted_keys is None:
            trusted_keys = (
                options.get("trusted_dnskeys")
                or options.get("dnskeys")
                or options.get("key_map")
            )
        if clock is None:
            clock = (
                now
                or time_func
                or time_function
                or options.get("time")
                or options.get("clock_func")
                or options.get("current_time")
                or options.get("time_source")
            )
        if clock is not None and not callable(clock):
            # Accept clock objects exposing time() or now() as well as plain
            # zero-argument functions.
            for attribute in ("time", "now"):
                method = getattr(clock, attribute, None)
                if callable(method):
                    clock = method
                    break
            else:
                raise TypeError("clock must be callable or have time()/now()")
        self.clock: Clock = clock if clock is not None else lambda: time.time()
        self.cleaning_interval = cleaning_interval
        self.trusted_keys: Dict[dns.name.Name, dns.rrset.RRset] = {}
        self.zones: Dict[dns.name.Name, _ZoneIndex] = {}
        self._heap: List[Tuple[float, int, dns.name.Name, dns.name.Name]] = []
        self._proof_serial = 0
        # Cache-wide monotonic version counter.  Never reset (not even by
        # flush()) so a ProofVersion token can never collide with a later
        # zone version.
        self._version_seq = 0
        self._lock = threading.RLock()

        # Observable complexity counters.  last_* are reset by each lookup.
        self.lookups = 0
        self.hits = 0
        self.misses = 0
        self.imported = 0
        self.evictions = 0
        self.index_probes = 0
        self.records_examined = 0
        self.ancestor_checks = 0
        self.last_index_probes = 0
        self.last_records_examined = 0
        self.last_ancestor_checks = 0
        self.last_result: Optional[str] = None

        if trusted_keys:
            for zone, value in dict(trusted_keys).items():
                self.add_trusted_keys(zone, value)

    # ------------------------------------------------------------------ keys

    def add_trusted_keys(self, zone: NameLike, keys: KeyLike) -> None:
        zname = _absolute_name(zone)
        rrset = dns.rrset.RRset(zname, dns.rdataclass.IN, dns.rdatatype.DNSKEY)

        def add_one(item: Any) -> None:
            if item is None:
                return
            candidate = getattr(item, "dnskey", None)
            if candidate is not None and isinstance(candidate, str):
                item = candidate
            if isinstance(item, str):
                rdata = dns.rdata.from_text(
                    dns.rdataclass.IN, dns.rdatatype.DNSKEY, item
                )
            elif isinstance(item, dns.rdata.Rdata):
                if item.rdtype != dns.rdatatype.DNSKEY:
                    raise TypeError("trusted key rdata must be DNSKEY")
                rdata = item
            else:
                raise TypeError("unsupported trusted DNSKEY value")
            rrset.add(rdata)

        if isinstance(keys, str) or isinstance(keys, dns.rdata.Rdata):
            add_one(keys)
        elif isinstance(keys, dns.rdataset.Rdataset):
            for rdata in keys:
                add_one(rdata)
        else:
            for key in keys:
                add_one(key)

        with self._lock:
            existing = self.trusted_keys.get(zname)
            if existing is not None:
                for rdata in rrset:
                    existing.add(rdata)
            else:
                self.trusted_keys[zname] = rrset
            self.zones.setdefault(zname, _ZoneIndex(zname))

    add_trusted_key = add_trusted_keys

    # ------------------------------------------------------------ import API

    def import_wire(self, wire: bytes, now: Optional[float] = None) -> ImportReport:
        """Parse and import a wire-encoded DNS response."""

        return self.import_response(dns.message.from_wire(wire), now=now)

    def import_response(
        self, message: dns.message.Message, now: Optional[float] = None
    ) -> ImportReport:
        """Validate and import SOA/NSEC proofs from a response message.

        Invalid or untrusted SOA/NSEC causes ``dns.dnssec.ValidationFailure``
        before any proof from this message is committed.  NSEC3 records are
        counted as ignored rather than trusted.  The AD flag is never read.

        Zone versions follow the SOA serial (RFC 1982 arithmetic).  The first
        validated SOA establishes the zone's version.  A message whose SOA is
        a newer version switches the zone only after the whole import
        validates; the switch discards all older-version evidence.  Messages
        with an older or incomparable serial are validated but then skipped:
        they never update the zone's evidence or expiry.  An NSEC is only
        imported when the same message carries a validated SOA for its zone;
        without one it is ignored and never participates in synthesis.
        """

        if isinstance(message, (bytes, bytearray)):
            message = dns.message.from_wire(message)

        now = float(self.clock() if now is None else now)
        all_rrsets = (
            list(message.answer) + list(message.authority) + list(message.additional)
        )
        rrsig_by_owner: Dict[Tuple[dns.name.Name, int], List[dns.rrset.RRset]] = {}
        for candidate_rrset in all_rrsets:
            if (
                isinstance(candidate_rrset, dns.rrset.RRset)
                and candidate_rrset.rdtype == dns.rdatatype.RRSIG
            ):
                key = (candidate_rrset.name, candidate_rrset.rdclass)
                rrsig_by_owner.setdefault(key, []).append(candidate_rrset)

        soa_candidates: List[Tuple[dns.name.Name, SOAProof, int]] = []
        pending_nsec: List[Tuple[Any, ...]] = []
        ignored_nsec3 = 0

        with self._lock:
            # First validate every trustworthy candidate.  Nothing is committed
            # until all SOA/NSEC records in this message have passed.
            for rrset in all_rrsets:
                if not isinstance(rrset, dns.rrset.RRset):
                    continue
                if rrset.rdclass != dns.rdataclass.IN:
                    continue
                if rrset.rdtype == dns.rdatatype.NSEC3:
                    ignored_nsec3 += 1
                    continue
                if rrset.rdtype not in (dns.rdatatype.SOA, dns.rdatatype.NSEC):
                    continue

                sig, sig_rrset = self._validate_rrset(
                    rrset,
                    rrsig_by_owner.get((rrset.name, rrset.rdclass), []),
                    now,
                )
                signer = _absolute_name(sig.signer)
                zone_index = self.zones.get(signer)
                if zone_index is None or signer not in self.trusted_keys:
                    raise dns.dnssec.ValidationFailure(
                        f"no fixed trusted DNSKEY for signer {signer}"
                    )

                sig_copy = dns.rrset.from_rdata(sig_rrset.name, sig_rrset.ttl, sig)
                not_before = float(sig.inception)
                sig_expires = float(sig.expiration)

                if rrset.rdtype == dns.rdatatype.SOA:
                    soa_rdata = rrset[0]
                    negative_ttl = min(int(rrset.ttl), int(soa_rdata.minimum))
                    expires_at = min(
                        now + negative_ttl,
                        sig_expires,
                    )
                    proof = SOAProof(
                        zone=signer,
                        rrset=_copy_rrset(rrset),
                        rrsig=sig_copy,
                        signer=signer,
                        minimum=int(soa_rdata.minimum),
                        negative_ttl=negative_ttl,
                        received_at=now,
                        expires_at=float(expires_at),
                        not_before=not_before,
                        serial=int(soa_rdata.serial),
                    )
                    soa_candidates.append((signer, proof, int(soa_rdata.serial)))
                else:
                    pending_nsec.append(
                        (rrset, sig_copy, signer, not_before, sig_expires)
                    )

            # Classify each zone's SOA against the confirmed serial.  Older
            # and incomparable versions are skipped wholesale: neither their
            # SOA nor their NSECs may update the zone's evidence or expiry.
            accepted_soa: Dict[dns.name.Name, Tuple[SOAProof, int, str]] = {}
            stale_zones: Set[dns.name.Name] = set()
            ignored_stale = 0
            for signer, proof, serial in soa_candidates:
                zindex = self.zones.get(signer)
                current = zindex.soa_serial if zindex is not None else None
                relation = _serial_relation(serial, current)
                if relation in ("old", "incomparable"):
                    stale_zones.add(signer)
                    ignored_stale += 1
                else:
                    accepted_soa[signer] = (proof, serial, relation)

            # Assign version ids for everything this import may commit.  New
            # ids come from a cache-wide counter so version tokens can never
            # collide, even across flush().
            zone_versions: Dict[dns.name.Name, int] = {}
            for signer, (proof, serial, relation) in accepted_soa.items():
                if relation == "same":
                    zindex = self.zones.get(signer)
                    zone_versions[signer] = zindex.version_id if zindex else 0
                else:
                    zone_versions[signer] = self._next_version_locked()

            # Bind NSECs strictly to this message's accepted SOA for their
            # zone.  Without it an NSEC has no determinable version and never
            # participates in synthesis.
            nsec_candidates: Dict[dns.name.Name, List[NSECProof]] = {}
            ignored_no_soa = 0
            for rrset, sig_copy, signer, not_before, sig_expires in pending_nsec:
                if signer in stale_zones:
                    ignored_stale += 1
                    continue
                entry = accepted_soa.get(signer)
                if entry is None:
                    ignored_no_soa += 1
                    continue
                soa = entry[0]
                if not soa.valid_at(now):
                    ignored_no_soa += 1
                    continue

                copied = _copy_rrset(rrset)
                for rdata in rrset:
                    types = self._nsec_types(rdata)
                    expires_at = min(
                        now + int(rrset.ttl),
                        soa.expires_at,
                        sig_expires,
                    )
                    proof = NSECProof(
                        zone=signer,
                        owner=_absolute_name(rrset.name, signer),
                        next_name=_absolute_name(rdata.next, signer),
                        types=set(types.keys()),
                        windows=tuple(rdata.windows),
                        rrset=copied,
                        rrsig=sig_copy,
                        soa=soa,
                        received_at=now,
                        expires_at=float(expires_at),
                        not_before=max(not_before, soa.not_before),
                        delegation=dns.rdatatype.NS in types and rrset.name != signer,
                        serial=self._next_serial_locked(),
                        version=zone_versions[signer],
                    )
                    nsec_candidates.setdefault(proof.owner, []).append(proof)

            # Commit.  A newer version clears the zone's old evidence before
            # the new proofs are added; the switch happens only now, after
            # the whole message has validated.
            report = ImportReport(
                ignored_nsec3=ignored_nsec3,
                ignored_stale=ignored_stale,
                ignored_no_soa=ignored_no_soa,
                stale=stale_zones,
            )
            for signer, (soa, serial, relation) in accepted_soa.items():
                zindex = self._zone_locked(signer)
                if relation == "new":
                    zindex.clear_evidence()
                    report.switched.add(signer)
                soa.version = zone_versions[signer]
                zindex.soa = soa
                zindex.soa_serial = serial
                zindex.version_id = zone_versions[signer]
                report.accepted_soa += 1
                report.zones.add(signer)
                report.versions[signer] = zone_versions[signer]

            for owner, proofs in nsec_candidates.items():
                zindex = self._zone_locked(proofs[0].zone)
                zindex.replace_owner(owner, proofs)
                report.accepted_nsec += len(proofs)
                report.zones.add(proofs[0].zone)
                self.imported += len(proofs)
                for proof in proofs:
                    self._heap_push_locked(proof.expires_at, proof)

            if accepted_soa or nsec_candidates:
                expiries = [soa.expires_at for soa, _, _ in accepted_soa.values()]
                expiries.extend(
                    proof.expires_at
                    for proofs in nsec_candidates.values()
                    for proof in proofs
                )
                report.expires_at = min(expiries)
            return report

    # Descriptive aliases for the response import API.
    import_message = import_response
    put_response = import_response
    store_response = import_response
    add_response = import_response
    add = import_response
    load_message = import_response
    process_response = import_response
    import_packet = import_response
    load_response = import_response

    def _next_serial_locked(self) -> int:
        self._proof_serial += 1
        return self._proof_serial

    def _next_version_locked(self) -> int:
        self._version_seq += 1
        return self._version_seq

    def _versions_current(self, versions: Mapping[dns.name.Name, int]) -> bool:
        with self._lock:
            for zone, version_id in versions.items():
                zindex = self.zones.get(zone)
                if zindex is None or zindex.version_id != version_id:
                    return False
            return True

    def current_versions(self) -> Dict[dns.name.Name, int]:
        """Snapshot of the current ``zone -> version id`` mapping."""

        with self._lock:
            return {
                zname: zindex.version_id
                for zname, zindex in self.zones.items()
                if zindex.version_id
            }

    def zone_serial(self, zone: NameLike) -> Optional[int]:
        """The confirmed SOA serial for *zone*, or ``None`` if not established.

        The serial is remembered even after the zone's evidence expires.
        """

        zname = _absolute_name(zone)
        with self._lock:
            zindex = self.zones.get(zname)
            return zindex.soa_serial if zindex is not None else None

    def proof_version(
        self, zones: Optional[Sequence[NameLike]] = None
    ) -> "ProofVersion":
        """A :class:`ProofVersion` token for the current zone versions.

        *zones* restricts the token to the given zones; by default every zone
        with an established version is included.
        """

        with self._lock:
            if zones is None:
                wanted = None
            else:
                wanted = {_absolute_name(zone) for zone in zones}
            versions = {
                zname: zindex.version_id
                for zname, zindex in self.zones.items()
                if zindex.version_id and (wanted is None or zname in wanted)
            }
        return ProofVersion(self, versions)

    def _heap_push_locked(self, expires_at: float, proof: NSECProof) -> None:
        heapq.heappush(
            self._heap,
            (float(expires_at), proof.serial, proof.zone, proof.owner),
        )

    def _zone_locked(self, zone: dns.name.Name) -> _ZoneIndex:
        index = self.zones.get(zone)
        if index is None:
            index = _ZoneIndex(zone)
            self.zones[zone] = index
        return index

    def _validate_rrset(
        self,
        rrset: dns.rrset.RRset,
        sig_rrsets: Sequence[dns.rrset.RRset],
        now: float,
    ) -> Tuple[dns.rdata.Rdata, dns.rrset.RRset]:
        for sig_rrset in sig_rrsets:
            for sig in sig_rrset:
                if getattr(sig, "type_covered", None) != rrset.rdtype:
                    continue
                try:
                    dns.dnssec.validate_rrsig(
                        rrset,
                        sig,
                        self.trusted_keys,
                        None,
                        now,
                    )
                    # dnspython's cryptographic validation uses the RRSIG's
                    # original TTL.  A received TTL above that value is a
                    # tampering/cache-extension attempt and must not be adopted.
                    if int(rrset.ttl) > int(sig.original_ttl):
                        raise dns.dnssec.ValidationFailure(
                            "RRset TTL exceeds RRSIG original TTL"
                        )
                    return sig, sig_rrset
                except Exception:
                    # Try another RRSIG; at least one successful fixed key is
                    # required.  We deliberately do not inspect message.flags.ad.
                    continue
        raise dns.dnssec.ValidationFailure(
            "no valid trusted RRSIG for "
            f"{rrset.name} {dns.rdatatype.to_text(rrset.rdtype)}"
        )

    @staticmethod
    def _nsec_types(rdata: dns.rdata.Rdata) -> Dict[int, bool]:
        result: Dict[int, bool] = {}
        for window, bitmap in rdata.windows:
            for byte_index, byte in enumerate(bitmap):
                if not byte:
                    continue
                for bit in range(8):
                    if byte & (0x80 >> bit):
                        rdtype = window * 256 + byte_index * 8 + bit
                        result[rdtype] = True
        return result

    # ------------------------------------------------------------ maintenance

    def cleanup_expired(self, now: Optional[float] = None) -> int:
        """Remove all proofs whose common lifetime has expired."""

        current = float(self.clock() if now is None else now)
        removed = 0
        compact_zones: Set[dns.name.Name] = set()
        with self._lock:
            while self._heap and self._heap[0][0] <= current:
                expires_at, serial, zname, owner = heapq.heappop(self._heap)
                zindex = self.zones.get(zname)
                if zindex is None:
                    continue
                proof = self._find_proof_locked(zindex, owner, serial)
                if proof is None or proof.expires_at != expires_at:
                    continue
                zindex.delete_owner_proof(proof)
                compact_zones.add(zname)
                removed += 1
                self.evictions += 1
            for zname in compact_zones:
                zindex = self.zones.get(zname)
                if zindex is not None:
                    zindex.compact_owners()
        return removed

    def _find_proof_locked(
        self, zindex: _ZoneIndex, owner: dns.name.Name, serial: int
    ) -> Optional[NSECProof]:
        for proof in zindex.by_owner.get(owner, []):
            if proof.serial == serial:
                return proof
        return None

    def _purge_if_due_locked(self, now: float) -> None:
        # The heap itself gives expiring records in O(k log n); no periodic
        # full scan is needed.  cleaning_interval is retained for callers that
        # want explicit time-based policy but does not hurt lookup complexity.
        if self._heap and self._heap[0][0] <= now:
            # Release/re-acquire is not needed because RLock is reentrant; call
            # the public cleanup logic through the locked implementation.
            self.cleanup_expired(now)

    def flush(self) -> None:
        with self._lock:
            self.zones = {name: _ZoneIndex(name) for name in self.trusted_keys}
            self._heap.clear()

    def __len__(self) -> int:
        with self._lock:
            return sum(
                len(proofs)
                for z in self.zones.values()
                for proofs in z.by_owner.values()
            )

    # -------------------------------------------------------------- querying

    def _select_zone_locked(self, qname: dns.name.Name) -> Optional[_ZoneIndex]:
        current = qname
        checks = 0
        while True:
            checks += 1
            zone = self.zones.get(current)
            if zone is not None and zone.soa is not None:
                self.ancestor_checks += checks
                self.last_ancestor_checks = checks
                return zone
            if current == dns.name.root:
                self.ancestor_checks += checks
                self.last_ancestor_checks = checks
                return None
            try:
                current = current.parent()
            except dns.name.NoParent:
                self.ancestor_checks += checks
                self.last_ancestor_checks = checks
                return None

    def _delegation_blocks_locked(
        self, zindex: _ZoneIndex, qname: dns.name.Name
    ) -> bool:
        current = qname
        while True:
            if current in zindex.cut_counts:
                # A signed NSEC with NS at a non-apex owner is a zone cut.
                # Do not use the parent's bitmap at or below that name; the
                # child may have its own authoritative data.  If a trusted
                # child key is configured, zone selection chooses that zone.
                return True
            if current == zindex.zone:
                return False
            try:
                current = current.parent()
            except dns.name.NoParent:
                return False

    def _proofs_at_locked(
        self, zindex: _ZoneIndex, owner: dns.name.Name, now: float
    ) -> List[NSECProof]:
        proofs = zindex.by_owner.get(owner, [])
        zindex.records_examined += len(proofs)
        self.records_examined += len(proofs)
        self.last_records_examined += len(proofs)
        return [proof for proof in proofs if proof.valid_at(now)]

    def _cover_proof_locked(
        self, zindex: _ZoneIndex, qname: dns.name.Name, now: float
    ) -> Optional[NSECProof]:
        owner = zindex.predecessor(qname, self)
        if owner is None:
            return None
        for proof in self._proofs_at_locked(zindex, owner, now):
            if _in_open_interval(qname, proof.owner, proof.next_name):
                return proof
        return None

    def lookup(
        self,
        qname: NameLike,
        rdtype: Union[int, str, dns.rdatatype.RdataType] = dns.rdatatype.A,
        rdclass: Union[int, str, dns.rdataclass.RdataClass] = dns.rdataclass.IN,
        now: Optional[float] = None,
    ) -> Optional[ProofDecision]:
        """Return a :class:`ProofDecision`, or ``None`` if proof is insufficient."""

        qname = _absolute_name(qname)
        rdtype = dns.rdatatype.RdataType.make(rdtype)
        rdclass = dns.rdataclass.RdataClass.make(rdclass)

        with self._lock:
            now = float(self.clock() if now is None else now)
            self.lookups += 1
            self.last_index_probes = 0
            self.last_records_examined = 0
            self.last_ancestor_checks = 0
            self.last_result = None
            self._purge_if_due_locked(now)

            if rdclass != dns.rdataclass.IN or (
                dns.rdatatype.is_metatype(rdtype) and rdtype != dns.rdatatype.ANY
            ):
                self._miss_locked("unsupported-class-or-type")
                return None

            zindex = self._select_zone_locked(qname)
            if zindex is None or zindex.soa is None or not zindex.soa.valid_at(now):
                self._miss_locked("no-valid-soa")
                return None
            if self._delegation_blocks_locked(zindex, qname):
                self._miss_locked("delegation")
                return None

            # Exact NSEC owner: this name exists and the bitmap describes it.
            if qname in zindex.by_owner:
                if rdtype == dns.rdatatype.ANY:
                    self._miss_locked("meta-any")
                    return None
                for proof in self._proofs_at_locked(zindex, qname, now):
                    if proof.has_type(rdtype) or proof.has_type(dns.rdatatype.CNAME):
                        self._miss_locked("type-or-alias-exists")
                        return None
                    decision = ProofDecision(
                        kind="nodata",
                        qname=qname,
                        rdtype=rdtype,
                        rdclass=rdclass,
                        zone=zindex.zone,
                        expires_at=min(proof.expires_at, zindex.soa.expires_at),
                        not_before=max(proof.not_before, zindex.soa.not_before),
                        soa=zindex.soa,
                        nsecs=[proof],
                        closest_encloser=qname,
                        versions={zindex.zone: zindex.version_id},
                    )
                    if decision.not_before <= now < decision.expires_at:
                        self._hit_locked(decision)
                        return decision
                self._miss_locked("expired-exact-proof")
                return None

            # A name can be an empty non-terminal because it is an ancestor of
            # a signed NSEC endpoint.  We do not turn that into NXDOMAIN.  If
            # there is no exact NSEC bitmap at the ENT, evidence for NODATA is
            # insufficient and the resolver should query upstream.
            if qname in zindex.known_counts:
                self._miss_locked("empty-nonterminal")
                return None

            # Find the closest ancestor known to exist from signed NSEC owners
            # and endpoints.
            closest = qname
            while True:
                if closest in zindex.known_counts:
                    break
                if closest == zindex.zone:
                    break
                closest = closest.parent()
            if closest not in zindex.known_counts:
                self._miss_locked("no-closest-encloser")
                return None

            closest_labels = len(closest.labels)
            next_closer = dns.name.Name(qname.labels[-closest_labels - 1 :])
            wildcard = dns.name.Name((b"*",) + closest.labels)

            cover_next = self._cover_proof_locked(zindex, next_closer, now)
            if cover_next is None:
                self._miss_locked("missing-next-closer-proof")
                return None
            cover_q = self._cover_proof_locked(zindex, qname, now)
            if cover_q is None:
                self._miss_locked("missing-qname-proof")
                return None

            # An exact wildcard NSEC owner means a wildcard exists; NXDOMAIN is
            # not legal.  Otherwise an interval must prove *.closest absent.
            if wildcard in zindex.by_owner:
                self._miss_locked("wildcard-exists")
                return None
            cover_wildcard = self._cover_proof_locked(zindex, wildcard, now)
            if cover_wildcard is None:
                self._miss_locked("missing-wildcard-proof")
                return None

            nsecs = self._unique_proofs([cover_next, cover_q, cover_wildcard])
            expires_at = min(
                [zindex.soa.expires_at] + [proof.expires_at for proof in nsecs]
            )
            not_before = max(
                [zindex.soa.not_before] + [proof.not_before for proof in nsecs]
            )
            decision = ProofDecision(
                kind="nxdomain",
                qname=qname,
                rdtype=rdtype,
                rdclass=rdclass,
                zone=zindex.zone,
                expires_at=expires_at,
                not_before=not_before,
                soa=zindex.soa,
                nsecs=nsecs,
                closest_encloser=closest,
                next_closer=next_closer,
                wildcard=wildcard,
                versions={zindex.zone: zindex.version_id},
            )
            if not decision.not_before <= now < decision.expires_at:
                self._miss_locked("proof-lifetime")
                return None
            self._hit_locked(decision)
            return decision

    @staticmethod
    def _unique_proofs(proofs: Sequence[NSECProof]) -> List[NSECProof]:
        result: List[NSECProof] = []
        seen: Set[int] = set()
        for proof in proofs:
            if proof.serial not in seen:
                seen.add(proof.serial)
                result.append(proof)
        return result

    def _hit_locked(self, decision: ProofDecision) -> None:
        self.hits += 1
        self.last_result = decision.kind

    def _miss_locked(self, reason: str) -> None:
        self.misses += 1
        self.last_result = f"miss:{reason}"

    # ------------------------------------------------------- message/answer

    def cap_message_ttls(
        self,
        message: dns.message.Message,
        expires_at: float,
        now: Optional[float] = None,
    ) -> dns.message.Message:
        """Return a deep-ish copy whose RR TTLs do not outlive the proof."""

        current = float(self.clock() if now is None else now)
        ttl = max(0, int(expires_at - current))
        clone = _copy_message(message)
        # The copied index would point at the pre-cap RRsets; force linear
        # RRset lookup until/unless the message rebuilds its index.
        clone.index = None
        # Do not rewrite additional: OPT/TSIG use the TTL field for protocol
        # data rather than as a cache lifetime.
        for section_name in ("answer", "authority"):
            section = getattr(clone, section_name, [])
            capped: List[dns.rrset.RRset] = []
            for rrset in section:
                if isinstance(rrset, dns.rrset.RRset):
                    capped.append(_copy_rrset(rrset, min(int(rrset.ttl), ttl)))
                else:
                    capped.append(rrset)
            setattr(clone, section_name, capped)
        return clone

    def synthesize_response(
        self,
        qname: NameLike,
        rdtype: Union[int, str, dns.rdatatype.RdataType] = dns.rdatatype.A,
        rdclass: Union[int, str, dns.rdataclass.RdataClass] = dns.rdataclass.IN,
        decision: Optional[ProofDecision] = None,
    ) -> Optional[dns.message.QueryMessage]:
        if decision is None:
            decision = self.lookup(qname, rdtype, rdclass)
        if decision is None:
            return None
        now = float(self.clock())
        ttl = decision.ttl_at(now)

        query = dns.message.make_query(
            decision.qname, decision.rdtype, decision.rdclass
        )
        message = dns.message.make_response(query)
        assert isinstance(message, dns.message.QueryMessage)
        message.flags |= dns.flags.AA | dns.flags.AD
        message.set_rcode(decision.rcode)

        authority: List[dns.rrset.RRset] = []
        authority.append(_copy_rrset(decision.soa.rrset, ttl))
        authority.append(_copy_rrset(decision.soa.rrsig, ttl))
        seen: Set[Tuple[dns.name.Name, int, int]] = set()
        for proof in decision.nsecs:
            key = (proof.rrset.name, proof.rrset.rdtype, proof.rrset.covers)
            if key not in seen:
                seen.add(key)
                authority.append(_copy_rrset(proof.rrset, ttl))
            sig_key = (proof.rrsig.name, dns.rdatatype.RRSIG, proof.rrsig.covers)
            if sig_key not in seen:
                seen.add(sig_key)
                authority.append(_copy_rrset(proof.rrsig, ttl))
        message.authority = authority
        # We replaced the section after make_response() may have created an
        # index.  A missing index makes find_rrset() scan the capped RRsets.
        message.index = None
        return message

    def response(
        self,
        qname: NameLike,
        rdtype: Union[int, str, dns.rdatatype.RdataType] = dns.rdatatype.A,
        rdclass: Union[int, str, dns.rdataclass.RdataClass] = dns.rdataclass.IN,
    ) -> Optional[dns.message.QueryMessage]:
        return self.synthesize_response(qname, rdtype, rdclass)

    def answer(
        self,
        qname: NameLike,
        rdtype: Union[int, str, dns.rdatatype.RdataType] = dns.rdatatype.A,
        rdclass: Union[int, str, dns.rdataclass.RdataClass] = dns.rdataclass.IN,
    ):
        """Build a bound :class:`dns.resolver.Answer`, or ``None``."""

        import dns.resolver

        qname = _absolute_name(qname)
        rdtype = dns.rdatatype.RdataType.make(rdtype)
        decision = self.lookup(qname, rdtype, rdclass)
        if decision is None:
            return None
        message = self.synthesize_response(qname, rdtype, rdclass, decision)
        assert message is not None
        answer_rdtype = (
            dns.rdatatype.ANY if decision.kind == "nxdomain" else decision.rdtype
        )
        answer = dns.resolver.Answer(
            qname,
            answer_rdtype,
            decision.rdclass,
            message,
            nameserver="negative-proof-cache",
            proof_expiration=decision.expires_at,
            proof_clock=self.clock,
            proof_version=(
                ProofVersion(self, decision.versions) if decision.versions else None
            ),
        )
        return answer

    def bind_imported_response(self, message: dns.message.Message):
        """Import *message* and return a TTL-capped bound Answer for its question."""

        import dns.resolver

        report = self.import_response(message)
        if not message.question:
            raise ProofError("response has no question")
        question = message.question[0]
        now = float(self.clock())
        expires_at = report.expires_at
        if expires_at is None:
            raise ProofError("response contains no adopted negative proof")
        capped = self.cap_message_ttls(message, expires_at, now)
        answer_rdtype = question.rdtype
        if capped.rcode() == dns.rcode.NXDOMAIN:
            answer_rdtype = dns.rdatatype.ANY
        return dns.resolver.Answer(
            question.name,
            answer_rdtype,
            question.rdclass,
            capped,
            proof_expiration=expires_at,
            proof_clock=self.clock,
            proof_version=(
                ProofVersion(self, report.versions) if report.versions else None
            ),
        )

    # Query API aliases.  get() returns a resolver Answer like the old cache;
    # lookup() returns the richer proof decision.
    get_proof = lookup
    find_proof = lookup
    prove = lookup
    get = answer

    # Compatibility with dns.resolver.CacheBase-style statistics names.
    @property
    def access_count(self) -> int:
        """Cumulative bounded index/record/ancestor accesses."""

        with self._lock:
            return self.index_probes + self.records_examined + self.ancestor_checks

    @property
    def last_access_count(self) -> int:
        """Index accesses made by the most recent :meth:`lookup`."""

        with self._lock:
            return (
                self.last_index_probes
                + self.last_records_examined
                + self.last_ancestor_checks
            )

    def hits_count(self) -> int:
        with self._lock:
            return self.hits

    def misses_count(self) -> int:
        with self._lock:
            return self.misses


ProofCache = NegativeProofCache
NegativeCache = NegativeProofCache
NSECProofCache = NegativeProofCache


def _copy_message(message: dns.message.Message) -> dns.message.Message:
    # dns.message objects do not provide a public copy(); deepcopy is safe for
    # parsed messages and keeps all RR data independent of caller mutation.
    import copy

    return copy.deepcopy(message)
