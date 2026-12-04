.. _inbound-xfr-class:

The dns.xfr.Inbound Class and make_query() function
---------------------------------------------------

The ``Inbound`` class provides support for inbound DNS zone transfers,
both AXFR and IXFR.  It is invoked by I/O code, i.e.
:py:func:`dns.query.inbound_xfr` or
:py:func:`dns.asyncquery.inbound_xfr`.  When a message related to the
transfer arrives, the I/O code calls the ``process_message()`` method
which adds the content to the pending transaction.

The ``make_query()`` function is used to making the query message for
the query methods to use in more complex situations, e.g. with TSIG or
EDNS.

.. autoclass:: dns.xfr.Inbound
   :members:

.. autofunction:: dns.xfr.make_query


Verifying transfers with an expected ZONEMD digest
---------------------------------------------------

All three transfer entry points — :class:`dns.xfr.Inbound`,
:py:func:`dns.query.inbound_xfr` and
:py:func:`dns.asyncquery.inbound_xfr` — accept an optional keyword
argument ``expected_digest=None``.  When it is ``None`` (the default),
the transfer is processed exactly as before.

When a ZONEMD Rdata obtained through an independent channel is passed
as ``expected_digest``, dnspython verifies the assembled zone against
it before the new version is published.  The supplied digest is the
only digest trusted; any ZONEMD records carried inside the transferred
zone are ignored for verification (the apex ZONEMD RRset is also
excluded from the ZONEMD hash computation per RFC 8976).

The following conditions are checked when the ``Inbound`` (and hence
the high-level functions) is constructed; any failure raises
``ValueError``:

* the transfer target is a :class:`dns.versioned.Zone` (a plain
  :class:`dns.zone.Zone` cannot be used with an expected digest);
* ``expected_digest`` is a
  :class:`dns.rdtypes.ANY.ZONEMD.ZONEMD` Rdata;
* its DNS class equals the zone's DNS class;
* its ZONEMD ``scheme`` is ``1`` (SIMPLE);
* its ZONEMD ``hash_algorithm`` is ``1`` (SHA-384) or ``2`` (SHA-512).

For AXFR, for IXFR carried as a delta sequence, and for an IXFR that
the server answers with a full AXFR-style zone, the complete assembled
zone is digested with the existing ZONEMD algorithm.  The apex SOA
serial of the assembled zone and the computed digest bytes must both
equal the values in ``expected_digest``.  For an IXFR that returns a
delta or an "already up-to-date" answer, the SOA serial of the
committed zone at the time of the first ``process_message()`` call must
also equal the IXFR request serial.  An "already up-to-date" answer
still verifies the whole current zone; on success the current version
is kept and no new version is published.

The transfer is based on the committed zone version observed by the
first ``process_message()`` call.  If another write transaction commits
a new version afterwards — even with the same SOA serial — the transfer
is rejected.  (The normal transaction machinery already makes other
writers wait while the transfer's write transaction is open, so
serialization is the common case.)  Serial mismatches, digest
mismatches and committed-version conflicts all raise
:class:`dns.zone.DigestVerificationFailure`.  On any error or incomplete
transfer the pending transaction is rolled back, so readers never see
partial transfer data: readers opened before the transfer keep their
original view, and readers opened after a successful verification see
only the fully published version.  ``process_message()`` returns
``True`` only after the transfer is complete, the digest has verified,
and the version that should be published has been committed.  If a UDP
IXFR asks for a TCP retry, the retry uses the same
``expected_digest``.

A typical flow with the synchronous I/O helper is::

    import dns.query
    import dns.versioned
    import dns.zone
    import dns.zonetypes

    # The expected digest comes from an independent, trusted channel,
    # e.g. a ZONEMD record distributed out of band.  Here we show how
    # to produce one from a trusted copy of the expected zone.
    trusted = dns.zone.from_file("trusted-example.zone", "example.")
    expected_digest = trusted.compute_digest(
        dns.zonetypes.DigestHashAlgorithm.SHA384
    )

    zone = dns.versioned.Zone("example.")
    dns.query.inbound_xfr(
        "192.0.2.53",
        zone,
        port=53,
        expected_digest=expected_digest,
    )
    # If the digest did not match, dns.zone.DigestVerificationFailure
    # was raised and the zone still contains its previous version.

The asynchronous API is identical apart from being awaited::

    await dns.asyncquery.inbound_xfr(
        "192.0.2.53", zone, expected_digest=expected_digest
    )

When driving the state machine directly, pass the digest to
:class:`dns.xfr.Inbound` and feed it the response messages::

    with dns.xfr.Inbound(
        zone,
        dns.rdatatype.AXFR,
        expected_digest=expected_digest,
    ) as inbound:
        while not inbound.done:
            message = receive_one_message()  # your I/O code
            inbound.process_message(message)

An expected digest can also be parsed directly from its presentation
form, for example when the independent channel delivered a ZONEMD
RRset as text::

    expected_digest = dns.rdata.from_text(
        "IN",
        "ZONEMD",
        "2018031900 1 1 c68090d90a7aed71...",
    )
