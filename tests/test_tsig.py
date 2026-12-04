# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import base64
import time
import unittest
from unittest.mock import Mock

import dns.exception
import dns.message
import dns.rcode
import dns.renderer
import dns.rdataclass
import dns.rdatatype
import dns.rdataset
import dns.rdtypes.ANY.TKEY
import dns.rrset
import dns.tsig
import dns.tsigkeyring

keyring = dns.tsigkeyring.from_text({"keyname.": "NjHwPsMKjdN++dOfE5iAiQ=="})

keyname = dns.name.from_text("keyname")


class TSIGTestCase(unittest.TestCase):
    def test_get_context(self):
        key = dns.tsig.Key("foo.com", "abcd", "hmac-sha256")
        ctx = dns.tsig.get_context(key)
        self.assertEqual(ctx.name, "hmac-sha256")
        key = dns.tsig.Key("foo.com", "abcd", "hmac-sha512")
        ctx = dns.tsig.get_context(key)
        self.assertEqual(ctx.name, "hmac-sha512")
        bogus = dns.tsig.Key("foo.com", "abcd", "bogus")
        with self.assertRaises(NotImplementedError):
            dns.tsig.get_context(bogus)

    def test_tsig_message_properties(self):
        m = dns.message.make_query("example", "a")
        self.assertIsNone(m.keyname)
        self.assertIsNone(m.keyalgorithm)
        self.assertIsNone(m.tsig_error)
        m.use_tsig(keyring, keyname)
        self.assertEqual(m.keyname, keyname)
        self.assertEqual(m.keyalgorithm, dns.tsig.default_algorithm)
        self.assertEqual(m.tsig_error, dns.rcode.NOERROR)
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname, tsig_error=dns.rcode.BADKEY)
        self.assertEqual(m.tsig_error, dns.rcode.BADKEY)

    def test_verify_mac_for_context(self):
        key = dns.tsig.Key("foo.com", "abcd", "hmac-sha512")
        ctx = dns.tsig.get_context(key)
        bad_expected = b"xxxxxxxxxx"
        with self.assertRaises(dns.tsig.BadSignature):
            ctx.verify(bad_expected)

    def test_validate(self):
        # make message and grab the TSIG
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname, algorithm=dns.tsig.HMAC_SHA256)
        w = m.to_wire()
        tsig = m.tsig[0]

        # get the time and create a key with matching characteristics
        now = int(time.time())
        key = dns.tsig.Key("foo.com", "abcd", "hmac-sha256")

        # add enough to the time to take it over the fudge amount
        with self.assertRaises(dns.tsig.BadTime):
            dns.tsig.validate(
                w, key, dns.name.from_text("foo.com"), tsig, now + 1000, b"", 0
            )

        # change the key name
        with self.assertRaises(dns.tsig.BadKey):
            dns.tsig.validate(w, key, dns.name.from_text("bar.com"), tsig, now, b"", 0)

        # change the key algorithm
        key = dns.tsig.Key("foo.com", "abcd", "hmac-sha512")
        with self.assertRaises(dns.tsig.BadAlgorithm):
            dns.tsig.validate(w, key, dns.name.from_text("foo.com"), tsig, now, b"", 0)

    def test_gssapi_context(self):
        def verify_signature(data, mac):
            if data == b"throw":
                raise Exception
            return None

        # mock out the gssapi context to return some dummy values
        gssapi_context_mock = Mock()
        gssapi_context_mock.get_signature.return_value = b"xxxxxxxxxxx"
        gssapi_context_mock.verify_signature.side_effect = verify_signature

        # create the key and add it to the keyring
        keyname = "gsstsigtest"
        key = dns.tsig.Key(keyname, gssapi_context_mock, "gss-tsig")
        ctx = dns.tsig.get_context(key)
        self.assertEqual(ctx.name, "gss-tsig")
        gsskeyname = dns.name.from_text(keyname)
        keyring[gsskeyname] = key

        # make sure we can get the keyring (no exception == success)
        text = dns.tsigkeyring.to_text(keyring)
        self.assertNotEqual(text, "")

        # test exceptional case for _verify_mac_for_context
        with self.assertRaises(dns.tsig.BadSignature):
            ctx.update(b"throw")
            ctx.verify(b"bogus")
        gssapi_context_mock.verify_signature.assert_called()
        self.assertEqual(gssapi_context_mock.verify_signature.call_count, 1)

        # simulate case where TKEY message is used to establish the context;
        # first, the query from the client
        tkey_message = dns.message.make_query(keyname, "tkey", "any")

        # test existent/non-existent keys in the keyring
        adapted_keyring = dns.tsig.GSSTSigAdapter(keyring)

        fetched_key = adapted_keyring(tkey_message, gsskeyname)
        self.assertEqual(fetched_key, key)
        key = adapted_keyring(None, gsskeyname)
        self.assertEqual(fetched_key, key)
        key = adapted_keyring(tkey_message, "dummy")
        self.assertEqual(key, None)

        # create a response, TKEY and turn it into bytes, simulating the server
        # sending the response to the query
        tkey_response = dns.message.make_response(tkey_message)
        key = base64.b64decode("KEYKEYKEYKEYKEYKEYKEYKEYKEYKEYKEYKEY")
        tkey = dns.rdtypes.ANY.TKEY.TKEY(
            dns.rdataclass.ANY,
            dns.rdatatype.TKEY,
            dns.name.from_text("gss-tsig."),
            1594203795,
            1594206664,
            3,
            0,
            key,
        )

        # add the TKEY answer and sign it
        tkey_response.set_rcode(dns.rcode.NOERROR)
        tkey_response.answer = [
            dns.rrset.from_rdata(dns.name.from_text(keyname), 0, tkey)
        ]
        tkey_response.use_tsig(
            keyring=dns.tsig.GSSTSigAdapter(keyring),
            keyname=gsskeyname,
            algorithm=dns.tsig.GSS_TSIG,
        )

        # "send" it to the client
        tkey_wire = tkey_response.to_wire()

        # grab the response from the "server" and simulate the client side
        dns.message.from_wire(tkey_wire, dns.tsig.GSSTSigAdapter(keyring))

        # assertions to make sure the "gssapi" functions were called
        gssapi_context_mock.get_signature.assert_called()
        self.assertEqual(gssapi_context_mock.get_signature.call_count, 1)
        gssapi_context_mock.verify_signature.assert_called()
        self.assertEqual(gssapi_context_mock.verify_signature.call_count, 2)
        gssapi_context_mock.step.assert_called()
        self.assertEqual(gssapi_context_mock.step.call_count, 1)

        # create example message and go to/from wire to simulate sign/verify
        # of regular messages
        a_message = dns.message.make_query("example", "a")
        a_message.use_tsig(dns.tsig.GSSTSigAdapter(keyring), gsskeyname)
        a_wire = a_message.to_wire()
        # not raising is passing
        dns.message.from_wire(a_wire, dns.tsig.GSSTSigAdapter(keyring))

        # assertions to make sure the "gssapi" functions were called again
        gssapi_context_mock.get_signature.assert_called()
        self.assertEqual(gssapi_context_mock.get_signature.call_count, 2)
        gssapi_context_mock.verify_signature.assert_called()
        self.assertEqual(gssapi_context_mock.verify_signature.call_count, 3)

    def test_sign_and_validate(self):
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname)
        w = m.to_wire()
        # not raising is passing
        dns.message.from_wire(w, keyring)

    def test_signature_is_invalid(self):
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname)
        w = m.to_wire()
        b = bytearray(w)
        # corrupt hash
        b[-7] = (b[-7] + 1) & 0xFF
        w = bytes(b)
        with self.assertRaises(dns.tsig.BadSignature):
            dns.message.from_wire(w, keyring)

    def test_signature_is_invalid_and_ignored(self):
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname)
        w = m.to_wire()
        b = bytearray(w)
        # corrupt hash
        b[-7] = (b[-7] + 1) & 0xFF
        w = bytes(b)
        m2 = dns.message.from_wire(w, False)
        self.assertIsNotNone(m2.tsig)

    def test_validate_with_bad_keyring(self):
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname)
        w = m.to_wire()

        # keyring == None is an error
        with self.assertRaises(dns.message.UnknownTSIGKey):
            dns.message.from_wire(w, None)
        # callable keyring that returns None is an error
        with self.assertRaises(dns.message.UnknownTSIGKey):
            dns.message.from_wire(w, lambda m, n: None)

    def test_sign_and_validate_with_other_data(self):
        m = dns.message.make_query("example", "a")
        m.use_tsig(keyring, keyname, other_data=b"other")
        w = m.to_wire()
        # not raising is passing
        dns.message.from_wire(w, keyring)

    def test_sign_respond_and_validate(self):
        mq = dns.message.make_query("example", "a")
        mq.use_tsig(keyring, keyname)
        wq = mq.to_wire()
        mq_with_tsig = dns.message.from_wire(wq, keyring)
        mr = dns.message.make_response(mq)
        mr.use_tsig(keyring, keyname)
        wr = mr.to_wire()
        dns.message.from_wire(wr, keyring, request_mac=mq_with_tsig.mac)

    def make_message_pair(self, qname="example", rdtype="A", tsig_error=0):
        q = dns.message.make_query(qname, rdtype)
        q.use_tsig(keyring=keyring, keyname=keyname)
        q.to_wire()  # to set q.mac
        r = dns.message.make_response(q, tsig_error=tsig_error)
        return (q, r)

    def test_peer_errors(self):
        items = [
            (dns.rcode.BADSIG, dns.tsig.PeerBadSignature),
            (dns.rcode.BADKEY, dns.tsig.PeerBadKey),
            (dns.rcode.BADTIME, dns.tsig.PeerBadTime),
            (dns.rcode.BADTRUNC, dns.tsig.PeerBadTruncation),
            (99, dns.tsig.PeerError),
        ]
        for err, ex in items:
            q, r = self.make_message_pair(tsig_error=err)
            w = r.to_wire()

            def bad():
                dns.message.from_wire(w, keyring=keyring, request_mac=q.mac)

            self.assertRaises(ex, bad)

    def _test_truncated_algorithm(self, alg, length):
        key = dns.tsig.Key("foo", b"abcdefg", algorithm=alg)
        q = dns.message.make_query("example", "a")
        q.use_tsig(key)
        q2 = dns.message.from_wire(q.to_wire(), keyring=key)

        self.assertTrue(q2.had_tsig)
        self.assertEqual(q2.tsig[0].algorithm, q.tsig[0].algorithm)
        self.assertEqual(len(q2.tsig[0].mac), length // 8)

    def test_hmac_sha256_128(self):
        self._test_truncated_algorithm(dns.tsig.HMAC_SHA256_128, 128)

    def test_hmac_sha384_192(self):
        self._test_truncated_algorithm(dns.tsig.HMAC_SHA384_192, 192)

    def test_hmac_sha512_256(self):
        self._test_truncated_algorithm(dns.tsig.HMAC_SHA512_256, 256)

    def _test_text_format(self, alg):
        key = dns.tsig.Key("foo", b"abcdefg", algorithm=alg)
        q = dns.message.make_query("example", "a")
        q.use_tsig(key)
        _ = q.to_wire()

        text = q.tsig[0].to_text()
        tsig2 = dns.rdata.from_text("ANY", "TSIG", text)
        self.assertEqual(tsig2, q.tsig[0])

        q = dns.message.make_query("example", "a")
        q.use_tsig(key, other_data=b"abc")
        q.use_tsig(key)
        _ = q.to_wire()

        text = q.tsig[0].to_text()
        tsig2 = dns.rdata.from_text("ANY", "TSIG", text)
        self.assertEqual(tsig2, q.tsig[0])

    def test_text_hmac_sha256_128(self):
        self._test_text_format(dns.tsig.HMAC_SHA256_128)

    def test_text_hmac_sha384_192(self):
        self._test_text_format(dns.tsig.HMAC_SHA384_192)

    def test_text_hmac_sha512_256(self):
        self._test_text_format(dns.tsig.HMAC_SHA512_256)

    def test_non_gss_key_repr(self):
        key = dns.tsig.Key(
            "foo", b"0123456789abcdef" * 2, algorithm=dns.tsig.HMAC_SHA256
        )
        self.assertEqual(
            repr(key),
            "<DNS key name='foo.', algorithm='hmac-sha256.', "
            + "secret="
            + "'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY='>",
        )

    def test_gss_key_repr(self):
        key = dns.tsig.Key("foo", None, algorithm=dns.tsig.GSS_TSIG)
        self.assertEqual(repr(key), "<DNS key name='foo.', algorithm='gss-tsig.'>")

    def _test_multi(self, pad):
        tm0 = """id 1
;QUESTION
example. IN AXFR
"""
        tm1 = """id 1
flags QR
;QUESTION
example. IN AXFR
;ANSWER
example. 300 IN SOA . . 1 2 3 4 5
example. 300 IN NS ns1.tld.
example. 300 IN NS ns2.tld.
"""
        tm2 = """id 1
flags QR
;ANSWER
example. 300 IN MX 10 mail.tld.
example. 300 IN SOA . . 1 2 3 4 5
"""
        m0 = dns.message.from_text(tm0)
        m0.use_edns(0, pad=pad)
        m0.use_tsig(keyring)
        w0 = m0.to_wire()
        m1 = dns.message.from_text(tm1)
        m1.use_edns(0, pad=pad)
        m1.use_tsig(keyring)
        m1.request_mac = m0.mac
        w1 = m1.to_wire(multi=True)
        if pad != 0:
            self.assertEqual(len(w1) % pad, 0)
        m2 = dns.message.from_text(tm2)
        m2.use_edns(0, pad=pad)
        m2.use_tsig(keyring)
        w2 = m2.to_wire(multi=True, tsig_ctx=m1.tsig_ctx)
        if pad != 0:
            self.assertEqual(len(w2) % pad, 0)
        m3 = dns.message.from_wire(w1, keyring=keyring, request_mac=m0.mac, multi=True)
        m4 = dns.message.from_wire(
            w2, keyring=keyring, multi=True, tsig_ctx=m3.tsig_ctx
        )
        # Not raising means we passed validation
        self.assertEqual(m1, m3)
        self.assertEqual(m2, m4)

    def test_multi(self):
        self._test_multi(0)

    def test_multi_with_pad(self):
        self._test_multi(468)

    def test_make_response_to_unverified(self):
        # Ensure that we can make a response to an unverified query that
        # contained a TSIG.
        q1 = dns.message.make_query("example", "a")
        q1.use_tsig(keyring, keyname)
        wire = q1.to_wire()

        q2 = dns.message.from_wire(wire, keyring=False)
        m = dns.message.make_response(q2)

        self.assertIsNone(m.tsig)

    def test_render_message_with_existing_tsig(self):
        q1 = dns.message.make_query("example", "a")
        q1.use_tsig(keyring, keyname)
        wire = q1.to_wire()

        # The TSIG record parsed from wire format is rendered if
        # it is not verified.
        q2 = dns.message.from_wire(wire, keyring=False)
        self.assertEqual(q2.to_wire(), wire)

        # The TSIG record parsed from wire format is rendered if
        # it is verified.
        q3 = dns.message.from_wire(wire, keyring=keyring)
        self.assertEqual(q3.to_wire(), wire)

        # A new TSIG record is generated if we call use_tsig().
        #
        # Note that this specifies a new key because if the same key were used,
        # the same TSIG record might be generated, and the wire format would
        # be identical.
        q4 = dns.message.from_wire(wire, keyring=keyring)
        q4.use_tsig(dns.tsig.Key(keyname, "abcd"))
        self.assertNotEqual(q4.to_wire(), wire)


class TSIGMultiChainRetryTestCase(unittest.TestCase):
    """HMAC-TSIG multi-message chain retry and fork semantics.

    This uses the module-level ``keyring``/``keyname`` HMAC fixture, the
    same key used by :meth:`TSIGTestCase._test_multi`.

    The supported retry pattern is to keep the chain context returned by
    the previous successful signing and pass that *same* context to the
    replacement frame::

        ctx = None  # ctx=None starts the chain on the first frame
        for frame in frames:
            while True:
                m = build_message(frame)  # shrink the frame if it is too big
                try:
                    wire = m.to_wire(multi=True, tsig_ctx=ctx)
                except dns.exception.TooBig:
                    frame = shrink(frame)  # drop records / lower max_size
                    continue
                ctx = m.tsig_ctx          # context for the next frame
                send(wire)
                break

    Signing digests a copy of the supplied context, so a failed attempt
    (or a successful attempt whose returned context is not used) never
    advances the context the caller keeps.  The same context can
    therefore be retried or used to fork independent chains.
    """

    algorithm = dns.tsig.HMAC_SHA256

    def setUp(self):
        self.key = dns.tsig.Key(keyname, keyring[keyname], self.algorithm)

    def _txt_rrset(self, owner="big.example", sizes=(255, 150)):
        # TXT character-strings are limited to 255 bytes each; the chosen
        # sizes render a message whose body fits in 512 bytes but whose
        # TSIG RR does not.
        text = " ".join('"' + ("x" * size) + '"' for size in sizes)
        rdataset = dns.rdataset.from_text("in", "txt", 30, text)
        return dns.rrset.from_rdata(
            dns.name.from_text(owner), 300, list(rdataset)[0]
        )

    def _verify_chain(self, wires):
        """Verify all frames of a chain using a fresh receiver context."""
        ctx = None
        for wire in wires:
            message = dns.message.from_wire(
                wire, keyring=keyring, multi=True, tsig_ctx=ctx
            )
            ctx = message.tsig_ctx
        return ctx

    def _renderer_frame(self, ctx, qname, qid, max_size=65535, extra=None):
        r = dns.renderer.Renderer(id=qid, flags=0, max_size=max_size)
        r.add_question(dns.name.from_text(qname), dns.rdatatype.A)
        if extra is not None:
            r.add_rrset(dns.renderer.ADDITIONAL, extra)
        r.write_header()
        new_ctx = r.add_multi_tsig(
            ctx,
            keyname,
            self.key,
            300,
            r.id,
            0,
            b"",
            b"",
            self.algorithm,
        )
        return r, r.get_wire(), new_ctx

    def _message_frame(self, qname, qid, ctx, extra=None, max_size=65535):
        m = dns.message.make_query(qname, dns.rdatatype.A)
        m.id = qid
        m.use_tsig(keyring, keyname, algorithm=self.algorithm)
        if extra is not None:
            m.additional = [extra]
        wire = m.to_wire(max_size=max_size, multi=True, tsig_ctx=ctx)
        return m, wire

    def test_renderer_toobig_rolls_back_and_context_is_reusable(self):
        # Common prefix: the first frame starts the chain with ctx=None.
        _r0, w0, ctx = self._renderer_frame(None, "example", 1)
        self._verify_chain([w0])

        # A frame with records that fit inside 512 bytes, leaving too
        # little room for the TSIG RR.
        big_rrset = self._txt_rrset(sizes=(255, 150))
        r = dns.renderer.Renderer(id=2, flags=0, max_size=512)
        r.add_question(dns.name.from_text("example"), dns.rdatatype.A)
        r.add_rrset(dns.renderer.ADDITIONAL, big_rrset)
        r.write_header()
        pre_sign_wire = r.get_wire()
        self.assertLessEqual(len(pre_sign_wire), 512)

        with self.assertRaises(dns.exception.TooBig):
            r.add_multi_tsig(
                ctx, keyname, self.key, 300, r.id, 0, b"", b"", self.algorithm
            )

        # The output buffer is rolled back to the pre-signature bytes.
        self.assertEqual(r.get_wire(), pre_sign_wire)

        # The passed context is unchanged and still chains from frame 0;
        # signing the shrunk replacement frame with it succeeds and the
        # receiver verifies the complete chain.
        _r2, w1, retry_ctx = self._renderer_frame(
            ctx, "example", 2, max_size=512
        )
        self.assertLessEqual(len(w1), 512)
        self.assertIsNot(retry_ctx, ctx)
        self._verify_chain([w0, w1])

    def test_message_to_wire_toobig_preserves_state_and_context(self):
        m = dns.message.make_query("chain.example", dns.rdatatype.A)
        m.id = 30
        m.use_tsig(keyring, keyname, algorithm=self.algorithm)
        w_before = m.to_wire(multi=True)
        mac_before = m.mac
        ctx_before = m.tsig_ctx
        wire_before = m.wire
        self.assertIsNotNone(ctx_before)
        self.assertEqual(wire_before, w_before)

        # The next frame is too large for a 512-byte message.
        m.additional = [self._txt_rrset(owner="huge.example", sizes=(255, 255))]
        with self.assertRaises(dns.exception.TooBig):
            m.to_wire(max_size=512, multi=True, tsig_ctx=m.tsig_ctx)

        # All observable Message state is left at its pre-call values.
        self.assertEqual(m.mac, mac_before)
        self.assertIs(m.tsig_ctx, ctx_before)
        self.assertEqual(m.wire, wire_before)

        # Shrink the frame (drop the oversized record) and retry the same
        # Message with the same signing context.
        m.additional = []
        w_after = m.to_wire(multi=True, tsig_ctx=ctx_before)
        self._verify_chain([w_before, w_after])
        self.assertIsNot(m.tsig_ctx, ctx_before)

    def test_same_context_forks_into_two_verifiable_chains(self):
        # Common prefix frame produced through Message.to_wire().
        m0, w0 = self._message_frame("prefix.example", 40, None)
        base_ctx = m0.tsig_ctx
        self.assertIsNotNone(base_ctx)

        # Sign two different next frames from the SAME context.  With a
        # mutating digest context the second call would build on the
        # state left by the first and its chain would not verify.
        _ma1, wa1 = self._message_frame("a.example", 41, base_ctx)
        ctx_a1 = _ma1.tsig_ctx
        _mb1, wb1 = self._message_frame("b.example", 42, base_ctx)
        ctx_b1 = _mb1.tsig_ctx

        # Continue each branch with its own returned context.
        _ma2, wa2 = self._message_frame("a-next.example", 43, ctx_a1)
        _mb2, wb2 = self._message_frame("b-next.example", 44, ctx_b1)

        self._verify_chain([w0, wa1, wa2])
        self._verify_chain([w0, wb1, wb2])

    def test_failed_attempt_does_not_affect_other_branch(self):
        m0, w0 = self._message_frame("prefix.example", 50, None)
        base_ctx = m0.tsig_ctx

        # A failed (too-big) attempt using the shared context; the record
        # fits in 512 bytes but the TSIG RR does not.
        big_rrset = self._txt_rrset(sizes=(255, 150))
        rbad = dns.renderer.Renderer(id=51, flags=0, max_size=512)
        rbad.add_question(dns.name.from_text("shared.example"), dns.rdatatype.A)
        rbad.add_rrset(dns.renderer.ADDITIONAL, big_rrset)
        rbad.write_header()
        with self.assertRaises(dns.exception.TooBig):
            rbad.add_multi_tsig(
                base_ctx,
                keyname,
                self.key,
                300,
                rbad.id,
                0,
                b"",
                b"",
                self.algorithm,
            )

        # ...and a successful branch-A signing also reuses the context.
        ma1, wa1 = self._message_frame("a.example", 52, base_ctx)
        ma2, wa2 = self._message_frame("a-next.example", 53, ma1.tsig_ctx)

        # Branch B is signed from the untouched shared context, after both
        # the failure and branch A's success.
        mb1, wb1 = self._message_frame("b.example", 54, base_ctx)
        mb2, wb2 = self._message_frame("b-next.example", 55, mb1.tsig_ctx)

        self._verify_chain([w0, wa1, wa2])
        self._verify_chain([w0, wb1, wb2])

    def test_sign_does_not_advance_supplied_context(self):
        _r0, _w0, ctx = self._renderer_frame(None, "example", 60)

        r = dns.renderer.Renderer(id=61, flags=0, max_size=65535)
        r.add_question(dns.name.from_text("example"), dns.rdatatype.A)
        r.write_header()
        wire = r.get_wire()
        template = dns.message.Message._make_tsig(
            keyname,
            self.algorithm,
            0,
            300,
            b"\x00" * dns.tsig.mac_sizes[self.algorithm],
            r.id,
            0,
            b"",
        )[0]
        fixed_time = 1700000000

        tsig1, next1 = dns.tsig.sign(
            wire, self.key, template, fixed_time, b"", ctx, True
        )
        tsig2, next2 = dns.tsig.sign(
            wire, self.key, template, fixed_time, b"", ctx, True
        )

        # The supplied context was copied and not advanced, so repeating
        # the identical attempt yields the identical MAC.
        self.assertEqual(tsig1.mac, tsig2.mac)
        self.assertIsNot(next1, next2)

        # The two returned continuation contexts are equivalent and can
        # each sign the same following frame.
        r2 = dns.renderer.Renderer(id=62, flags=0, max_size=65535)
        r2.add_question(dns.name.from_text("example"), dns.rdatatype.A)
        r2.write_header()
        wire2 = r2.get_wire()
        template2 = dns.message.Message._make_tsig(
            keyname,
            self.algorithm,
            0,
            300,
            b"\x00" * dns.tsig.mac_sizes[self.algorithm],
            r2.id,
            0,
            b"",
        )[0]
        tsig3, _ = dns.tsig.sign(
            wire2, self.key, template2, fixed_time + 1, b"", next1, True
        )
        tsig4, _ = dns.tsig.sign(
            wire2, self.key, template2, fixed_time + 1, b"", next2, True
        )
        self.assertEqual(tsig3.mac, tsig4.mac)

    def test_contexts_from_three_entry_points_are_interchangeable(self):
        # Frame 0: dns.tsig.sign(ctx=None) directly, rendered with the
        # same TSIG writer used by Renderer.add_multi_tsig().
        r0 = dns.renderer.Renderer(id=70, flags=0, max_size=65535)
        r0.add_question(dns.name.from_text("ep0.example"), dns.rdatatype.A)
        r0.write_header()
        template0 = dns.message.Message._make_tsig(
            keyname,
            self.algorithm,
            0,
            300,
            b"\x00" * dns.tsig.mac_sizes[self.algorithm],
            r0.id,
            0,
            b"",
        )[0]
        tsig0, ctx0 = dns.tsig.sign(
            r0.get_wire(), self.key, template0, int(time.time()), b"", None, True
        )
        r0._write_tsig(tsig0, keyname)
        w0 = r0.get_wire()

        # Frame 1: Renderer.add_multi_tsig() continues from the
        # dns.tsig.sign() context and returns the next one.
        r1, w1, ctx1 = self._renderer_frame(ctx0, "ep1.example", 71)

        # Frame 2: Message.to_wire() continues from the renderer context
        # and exposes the next context as Message.tsig_ctx.
        m2, w2 = self._message_frame("ep2.example", 72, ctx1)
        ctx2 = m2.tsig_ctx

        # Frame 3: dns.tsig.sign() continues from the Message context.
        r3 = dns.renderer.Renderer(id=73, flags=0, max_size=65535)
        r3.add_question(dns.name.from_text("ep3.example"), dns.rdatatype.A)
        r3.write_header()
        template3 = dns.message.Message._make_tsig(
            keyname,
            self.algorithm,
            0,
            300,
            b"\x00" * dns.tsig.mac_sizes[self.algorithm],
            r3.id,
            0,
            b"",
        )[0]
        tsig3, _ctx3 = dns.tsig.sign(
            r3.get_wire(),
            self.key,
            template3,
            int(time.time()),
            b"",
            ctx2,
            True,
        )
        r3._write_tsig(tsig3, keyname)
        w3 = r3.get_wire()

        self._verify_chain([w0, w1, w2, w3])

    def test_long_chain_with_large_frames_verifies(self):
        # A linear chain of several large frames: the context kept by the
        # caller is always the small per-chain continuation context, not a
        # buffer of all previous wire data.
        wires = []
        ctx = None
        for i in range(8):
            rrset = self._txt_rrset(
                owner=f"big{i}.example", sizes=(255, 200 if i % 2 else 120)
            )
            _r, wire, ctx = self._renderer_frame(
                ctx, f"frame{i}.example", 80 + i, extra=rrset
            )
            wires.append(wire)
        self._verify_chain(wires)
