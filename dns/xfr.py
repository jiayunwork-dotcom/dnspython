# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

from typing import Any, List, Tuple, cast

import dns.edns
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataset
import dns.rdatatype
import dns.rdtypes
import dns.rdtypes.ANY
import dns.rdtypes.ANY.SMIMEA
import dns.rdtypes.ANY.SOA
import dns.rdtypes.ANY.ZONEMD
import dns.rdtypes.svcbbase
import dns.serial
import dns.transaction
import dns.tsig
import dns.versioned
import dns.zone
import dns.zonetypes


class TransferError(dns.exception.DNSException):
    """A zone transfer response got a non-zero rcode."""

    def __init__(self, rcode):
        message = f"Zone transfer error: {dns.rcode.to_text(rcode)}"
        super().__init__(message)
        self.rcode = rcode


class SerialWentBackwards(dns.exception.FormError):
    """The current serial number is less than the serial we know."""


class UseTCP(dns.exception.DNSException):
    """This IXFR cannot be completed with UDP."""


def validate_expected_digest(
    txn_manager: dns.transaction.TransactionManager,
    expected_digest: dns.rdtypes.ANY.ZONEMD.ZONEMD | None,
) -> None:
    """Validate the ``expected_digest`` argument of a verified transfer.

    If *expected_digest* is ``None``, this is a no-op and the transfer
    behaves as before.  Otherwise all of the following must hold, or
    ``ValueError`` is raised:

    * *txn_manager* is a :class:`dns.versioned.Zone`;
    * *expected_digest* is a
      :class:`dns.rdtypes.ANY.ZONEMD.ZONEMD` Rdata;
    * its DNS class equals the zone's DNS class;
    * its ZONEMD scheme is ``1`` (SIMPLE);
    * its hash algorithm is ``1`` (SHA-384) or ``2`` (SHA-512).
    """
    if expected_digest is None:
        return
    if not isinstance(txn_manager, dns.versioned.Zone):
        raise ValueError(
            "expected_digest requires the transfer target to be a "
            "dns.versioned.Zone"
        )
    if not isinstance(expected_digest, dns.rdtypes.ANY.ZONEMD.ZONEMD):
        raise ValueError(
            "expected_digest must be a dns.rdtypes.ANY.ZONEMD.ZONEMD Rdata"
        )
    if expected_digest.rdclass != txn_manager.get_class():
        raise ValueError(
            "expected_digest Rdata DNS class does not match the zone class"
        )
    if expected_digest.scheme != dns.zonetypes.DigestScheme.SIMPLE:
        raise ValueError("expected_digest scheme must be 1 (ZONEMD SIMPLE)")
    if expected_digest.hash_algorithm not in (
        dns.zonetypes.DigestHashAlgorithm.SHA384,
        dns.zonetypes.DigestHashAlgorithm.SHA512,
    ):
        raise ValueError(
            "expected_digest hash_algorithm must be 1 (SHA-384) or "
            "2 (SHA-512)"
        )


class Inbound:
    """
    State machine for zone transfers.
    """

    def __init__(
        self,
        txn_manager: dns.transaction.TransactionManager,
        rdtype: dns.rdatatype.RdataType = dns.rdatatype.AXFR,
        serial: int | None = None,
        is_udp: bool = False,
        expected_digest: dns.rdtypes.ANY.ZONEMD.ZONEMD | None = None,
    ):
        """Initialize an inbound zone transfer.

        *txn_manager* is a :py:class:`dns.transaction.TransactionManager`.

        *rdtype* can be `dns.rdatatype.AXFR` or `dns.rdatatype.IXFR`

        *serial* is the base serial number for IXFRs, and is required in
        that case.

        *is_udp*, a ``bool`` indidicates if UDP is being used for this
        XFR.

        *expected_digest* is an optional caller-supplied
        :class:`dns.rdtypes.ANY.ZONEMD.ZONEMD` Rdata, obtained through
        an independent channel.  If ``None`` (the default), the transfer
        is processed without digest verification.  If supplied, the
        transfer target must be a :class:`dns.versioned.Zone`, the
        digest must use the zone's DNS class, ZONEMD scheme ``1`` and
        hash algorithm ``1`` (SHA-384) or ``2`` (SHA-512); otherwise
        ``ValueError`` is raised.

        When a digest is supplied, the fully assembled zone is checked
        against it before the new version is published: the apex SOA
        serial and the computed ZONEMD digest bytes must match
        *expected_digest*.  For an IXFR carrying a delta or an
        up-to-date answer, the SOA serial of the committed zone at the
        time of the first :meth:`process_message` call must also equal
        the IXFR request serial.  If the committed zone version changed
        after the transfer started, or any serial or digest check
        fails, :class:`dns.zone.DigestVerificationFailure` is raised and
        no partial result is published.
        """
        self.txn_manager = txn_manager
        self.txn: dns.transaction.Transaction | None = None
        self.rdtype = rdtype
        if rdtype == dns.rdatatype.IXFR:
            if serial is None:
                raise ValueError("a starting serial must be supplied for IXFRs")
            self.incremental = True
        elif rdtype == dns.rdatatype.AXFR:
            if is_udp:
                raise ValueError("is_udp specified for AXFR")
            self.incremental = False
        else:
            raise ValueError("rdtype is not IXFR or AXFR")
        self.serial = serial
        # The original IXFR request serial; self.serial is updated while
        # processing an IXFR delta sequence.
        self.request_serial = serial
        self.is_udp = is_udp
        self.expected_digest = expected_digest
        validate_expected_digest(txn_manager, expected_digest)
        (_, _, self.origin) = txn_manager.origin_information()
        self.soa_rdataset: dns.rdataset.Rdataset | None = None
        self.done = False
        self.expecting_SOA = False
        self.delete_mode = False
        # Identity and apex SOA serial of the committed zone version when
        # the first process_message() call starts the transfer.  These
        # pin the baseline the transfer is allowed to build on.
        self.baseline_version_id: int | None = None
        self.baseline_soa_serial: int | None = None

    def process_message(self, message: dns.message.Message) -> bool:
        """Process one message in the transfer.

        The message should have the same relativization as was specified when
        the `dns.xfr.Inbound` was created.  The message should also have been
        created with `one_rr_per_rrset=True` because order matters.

        Returns `True` if the transfer is complete, and `False` otherwise.
        """
        if self.txn is None:
            self.txn = self.txn_manager.writer(not self.incremental)
            if self.expected_digest is not None:
                self._pin_baseline()
        rcode = message.rcode()
        if rcode != dns.rcode.NOERROR:
            raise TransferError(rcode)
        #
        # We don't require a question section, but if it is present is
        # should be correct.
        #
        if len(message.question) > 0:
            if message.question[0].name != self.origin:
                raise dns.exception.FormError("wrong question name")
            if message.question[0].rdtype != self.rdtype:
                raise dns.exception.FormError("wrong question rdatatype")
        answer_index = 0
        if self.soa_rdataset is None:
            #
            # This is the first message.  We're expecting an SOA at
            # the origin.
            #
            if not message.answer or message.answer[0].name != self.origin:
                raise dns.exception.FormError("No answer or RRset not for zone origin")
            rrset = message.answer[0]
            rdataset = rrset
            if rdataset.rdtype != dns.rdatatype.SOA:
                raise dns.exception.FormError("first RRset is not an SOA")
            answer_index = 1
            self.soa_rdataset = rdataset.copy()  # pyright: ignore
            if self.incremental:
                assert self.soa_rdataset is not None
                soa = cast(dns.rdtypes.ANY.SOA.SOA, self.soa_rdataset[0])
                if soa.serial == self.serial:
                    #
                    # We're already up-to-date.
                    #
                    if self.expected_digest is not None:
                        # The transfer carries no changes, but we still
                        # verify the complete current zone against the
                        # caller-supplied digest.  On success the current
                        # published version is kept; no new version is
                        # committed.
                        self._check_baseline_serial_matches_request()
                        self._verify_assembled_digest()
                    self.done = True
                elif dns.serial.Serial(soa.serial) < self.serial:
                    # It went backwards!
                    raise SerialWentBackwards
                else:
                    if self.is_udp and len(message.answer[answer_index:]) == 0:
                        #
                        # There are no more records, so this is the
                        # "truncated" response.  Say to use TCP
                        #
                        raise UseTCP
                    #
                    # Note we're expecting another SOA so we can detect
                    # if this IXFR response is an AXFR-style response.
                    #
                    self.expecting_SOA = True
        #
        # Process the answer section (other than the initial SOA in
        # the first message).
        #
        for rrset in message.answer[answer_index:]:
            name = rrset.name
            rdataset = rrset
            if self.done:
                raise dns.exception.FormError("answers after final SOA")
            assert self.txn is not None  # for mypy
            if rdataset.rdtype == dns.rdatatype.SOA and name == self.origin:
                #
                # Every time we see an origin SOA delete_mode inverts
                #
                if self.incremental:
                    self.delete_mode = not self.delete_mode
                #
                # If this SOA Rdataset is equal to the first we saw
                # then we're finished. If this is an IXFR we also
                # check that we're seeing the record in the expected
                # part of the response.
                #
                if rdataset == self.soa_rdataset and (
                    (not self.incremental) or self.delete_mode
                ):
                    #
                    # This is the final SOA
                    #
                    soa = cast(dns.rdtypes.ANY.SOA.SOA, rdataset[0])
                    if self.expecting_SOA:
                        # We got an empty IXFR sequence!
                        raise dns.exception.FormError("empty IXFR sequence")
                    if self.incremental and self.serial != soa.serial:
                        raise dns.exception.FormError("unexpected end of IXFR sequence")
                    self.txn.replace(name, rdataset)
                    if self.expected_digest is not None:
                        # Everything has been assembled into the pending
                        # transaction.  Verify serial, digest and version
                        # conflict before publishing the new version.  A
                        # failure raises and the context manager rolls the
                        # transaction back, so no change becomes visible.
                        self._verify_assembled_digest()
                    self.txn.commit()
                    self.txn = None
                    self.done = True
                else:
                    #
                    # This is not the final SOA
                    #
                    self.expecting_SOA = False
                    soa = cast(dns.rdtypes.ANY.SOA.SOA, rdataset[0])
                    if self.incremental:
                        if self.delete_mode:
                            # This is the start of an IXFR deletion set
                            if soa.serial != self.serial:
                                raise dns.exception.FormError(
                                    "IXFR base serial mismatch"
                                )
                            if self.expected_digest is not None:
                                # This is a delta IXFR, so the committed
                                # zone at the first process_message call
                                # must be the base the request serial names.
                                self._check_baseline_serial_matches_request()
                        else:
                            # This is the start of an IXFR addition set
                            self.serial = soa.serial
                            self.txn.replace(name, rdataset)
                    else:
                        # We saw a non-final SOA for the origin in an AXFR.
                        raise dns.exception.FormError("unexpected origin SOA in AXFR")
                continue
            if self.expecting_SOA:
                #
                # We made an IXFR request and are expecting another
                # SOA RR, but saw something else, so this must be an
                # AXFR response.
                #
                self.incremental = False
                self.expecting_SOA = False
                self.delete_mode = False
                self.txn.rollback()
                self.txn = self.txn_manager.writer(True)
                #
                # Note we are falling through into the code below
                # so whatever rdataset this was gets written.
                #
            # Add or remove the data
            if self.delete_mode:
                self.txn.delete_exact(name, rdataset)
            else:
                self.txn.add(name, rdataset)
        if self.is_udp and not self.done:
            #
            # This is a UDP IXFR and we didn't get to done, and we didn't
            # get the proper "truncated" response
            #
            raise dns.exception.FormError("unexpected end of UDP IXFR")
        return self.done

    #
    # ZONEMD expected-digest verification
    #

    def _verified_zone(self) -> dns.versioned.Zone:
        # validate_expected_digest() in __init__ guarantees the manager
        # is a dns.versioned.Zone whenever expected_digest is not None.
        return cast(dns.versioned.Zone, self.txn_manager)

    def _pin_baseline(self) -> None:
        """Record the committed zone version the transfer starts from.

        This is called from the first :meth:`process_message` call, after
        the transfer's writer transaction has been acquired.  The version
        id is used later to detect a competing commit, and the apex SOA
        serial is used for the IXFR request-serial check.
        """
        zone = self._verified_zone()
        with zone.reader() as reader:
            assert reader.version is not None
            self.baseline_version_id = reader.version.id
            soa_rdataset = reader.get(self.origin, dns.rdatatype.SOA)
        if soa_rdataset is not None and len(soa_rdataset) > 0:
            soa = cast(dns.rdtypes.ANY.SOA.SOA, soa_rdataset[0])
            self.baseline_soa_serial = soa.serial

    def _check_baseline_serial_matches_request(self) -> None:
        if self.baseline_soa_serial != self.request_serial:
            raise dns.zone.DigestVerificationFailure(
                "the SOA serial of the committed zone at the first "
                "process_message call does not match the IXFR request "
                "serial"
            )

    def _verify_assembled_digest(self) -> None:
        """Verify the fully assembled pending zone against the digest.

        Checks the committed version conflict, the assembled apex SOA
        serial and the computed ZONEMD digest bytes.  Raises
        :class:`dns.zone.DigestVerificationFailure` on any mismatch.
        """
        expected = self.expected_digest
        if expected is None:
            return
        zone = self._verified_zone()
        assert self.baseline_version_id is not None
        # Another write transaction must not have published a new version
        # after the baseline was pinned.  This can only be reached through
        # the IXFR-to-AXFR transaction replacement window in normal use,
        # but the check is enforced unconditionally for verified transfers.
        with zone.reader() as current_reader:
            assert current_reader.version is not None
            current_version_id = current_reader.version.id
        if current_version_id != self.baseline_version_id:
            raise dns.zone.DigestVerificationFailure(
                "the committed zone version changed after the transfer "
                "started; refusing to publish this transfer"
            )
        assert self.txn is not None
        txn = cast(dns.zone.Transaction, self.txn)
        soa_rdataset = txn.get(self.origin, dns.rdatatype.SOA)
        if soa_rdataset is None or len(soa_rdataset) == 0:
            raise dns.zone.DigestVerificationFailure(
                "the assembled zone has no apex SOA RRset"
            )
        soa = cast(dns.rdtypes.ANY.SOA.SOA, soa_rdataset[0])
        if soa.serial != expected.serial:
            raise dns.zone.DigestVerificationFailure(
                "the assembled zone apex SOA serial does not match the "
                "serial in expected_digest"
            )
        assert txn.version is not None
        computed = dns.zone._compute_zone_digest(
            txn.version.items(),
            zone.origin,
            zone.relativize,
            expected.hash_algorithm,
            expected.scheme,
        )
        if computed != expected.digest:
            raise dns.zone.DigestVerificationFailure(
                "the ZONEMD digest computed over the assembled zone does "
                "not match expected_digest"
            )

    #
    # Inbounds are context managers.
    #

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.txn:
            self.txn.rollback()
        return False


def make_query(
    txn_manager: dns.transaction.TransactionManager,
    serial: int | None = 0,
    use_edns: int | bool | None = None,
    ednsflags: int | None = None,
    payload: int | None = None,
    request_payload: int | None = None,
    options: List[dns.edns.Option] | None = None,
    keyring: Any = None,
    keyname: dns.name.Name | None = None,
    keyalgorithm: dns.name.Name | str = dns.tsig.default_algorithm,
) -> Tuple[dns.message.QueryMessage, int | None]:
    """Make an AXFR or IXFR query.

    *txn_manager* is a ``dns.transaction.TransactionManager``, typically a
    ``dns.zone.Zone``.

    *serial* is an ``int`` or ``None``.  If 0, then IXFR will be
    attempted using the most recent serial number from the
    *txn_manager*; it is the caller's responsibility to ensure there
    are no write transactions active that could invalidate the
    retrieved serial.  If a serial cannot be determined, AXFR will be
    forced.  Other integer values are the starting serial to use.
    ``None`` forces an AXFR.

    Please see the documentation for :py:func:`dns.message.make_query` and
    :py:func:`dns.message.Message.use_tsig` for details on the other parameters
    to this function.

    Returns a `(query, serial)` tuple.
    """
    (zone_origin, _, origin) = txn_manager.origin_information()
    if zone_origin is None:
        raise ValueError("no zone origin")
    if serial is None:
        rdtype = dns.rdatatype.AXFR
    elif not isinstance(serial, int):
        raise ValueError("serial is not an integer")
    elif serial == 0:
        with txn_manager.reader() as txn:
            rdataset = txn.get(origin, "SOA")
            if rdataset:
                soa = cast(dns.rdtypes.ANY.SOA.SOA, rdataset[0])
                serial = soa.serial
                rdtype = dns.rdatatype.IXFR
            else:
                serial = None
                rdtype = dns.rdatatype.AXFR
    elif serial > 0 and serial < 4294967296:
        rdtype = dns.rdatatype.IXFR
    else:
        raise ValueError("serial out-of-range")
    rdclass = txn_manager.get_class()
    q = dns.message.make_query(
        zone_origin,
        rdtype,
        rdclass,
        use_edns,
        False,
        ednsflags,
        payload,
        request_payload,
        options,
    )
    if serial is not None:
        rdata = dns.rdata.from_text(rdclass, "SOA", f". . {serial} 0 0 0 0")
        rrset = q.find_rrset(
            q.authority, zone_origin, rdclass, dns.rdatatype.SOA, create=True
        )
        rrset.add(rdata, 0)
    if keyring is not None:
        q.use_tsig(keyring, keyname, algorithm=keyalgorithm)
    return (q, serial)


def extract_serial_from_query(query: dns.message.Message) -> int | None:
    """Extract the SOA serial number from query if it is an IXFR and return
    it, otherwise return None.

    *query* is a dns.message.QueryMessage that is an IXFR or AXFR request.

    Raises if the query is not an IXFR or AXFR, or if an IXFR doesn't have
    an appropriate SOA RRset in the authority section.
    """
    if not isinstance(query, dns.message.QueryMessage):
        raise ValueError("query not a QueryMessage")
    question = query.question[0]
    if question.rdtype == dns.rdatatype.AXFR:
        return None
    elif question.rdtype != dns.rdatatype.IXFR:
        raise ValueError("query is not an AXFR or IXFR")
    soa_rrset = query.find_rrset(
        query.authority, question.name, question.rdclass, dns.rdatatype.SOA
    )
    soa = cast(dns.rdtypes.ANY.SOA.SOA, soa_rrset[0])
    return soa.serial
