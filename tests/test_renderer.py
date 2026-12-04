# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import unittest

import dns.exception
import dns.flags
import dns.message
import dns.renderer
import dns.tsig
import dns.tsigkeyring

basic_answer = """flags QR
edns 0
payload 4096
;QUESTION
foo.example. IN A
;ANSWER
foo.example. 30 IN A 10.0.0.1
foo.example. 30 IN A 10.0.0.2
"""


class RendererTestCase(unittest.TestCase):
    def test_basic(self):
        r = dns.renderer.Renderer(flags=dns.flags.QR, max_size=512)
        qname = dns.name.from_text("foo.example")
        r.add_question(qname, dns.rdatatype.A)
        rds = dns.rdataset.from_text("in", "a", 30, "10.0.0.1", "10.0.0.2")
        r.add_rdataset(dns.renderer.ANSWER, qname, rds)
        r.add_edns(0, 0, 4096)
        r.write_header()
        wire = r.get_wire()
        message = dns.message.from_wire(wire)
        expected = dns.message.from_text(basic_answer)
        # Our rendered message purposely has a random query id so we
        # exercise that code, so copy it into the expected message.
        expected.id = message.id
        self.assertEqual(message, expected)

    def test_tsig(self):
        r = dns.renderer.Renderer(flags=dns.flags.RD, max_size=512)
        qname = dns.name.from_text("foo.example")
        r.add_question(qname, dns.rdatatype.A)
        keyring = dns.tsigkeyring.from_text({"key": "12345678"})
        keyname = next(iter(keyring))
        r.write_header()
        r.add_tsig(
            keyname, keyring[keyname], 300, r.id, 0, b"", b"", dns.tsig.HMAC_SHA256
        )
        wire = r.get_wire()
        message = dns.message.from_wire(wire, keyring=keyring)
        expected = dns.message.make_query(qname, dns.rdatatype.A)
        expected.id = message.id
        self.assertEqual(message, expected)

    def test_multi_tsig(self):
        qname = dns.name.from_text("foo.example")
        keyring = dns.tsigkeyring.from_text({"key": "12345678"})
        keyname = next(iter(keyring))

        r = dns.renderer.Renderer(flags=dns.flags.RD, max_size=512)
        r.add_question(qname, dns.rdatatype.A)
        r.write_header()
        ctx = r.add_multi_tsig(
            None,
            keyname,
            keyring[keyname],
            300,
            r.id,
            0,
            b"",
            b"",
            dns.tsig.HMAC_SHA256,
        )
        wire = r.get_wire()
        message = dns.message.from_wire(wire, keyring=keyring, multi=True)
        expected = dns.message.make_query(qname, dns.rdatatype.A)
        expected.id = message.id
        self.assertEqual(message, expected)

        r = dns.renderer.Renderer(flags=dns.flags.RD, max_size=512)
        r.add_question(qname, dns.rdatatype.A)
        r.write_header()
        ctx = r.add_multi_tsig(
            ctx, keyname, keyring[keyname], 300, r.id, 0, b"", b"", dns.tsig.HMAC_SHA256
        )
        wire = r.get_wire()
        message = dns.message.from_wire(
            wire, keyring=keyring, tsig_ctx=message.tsig_ctx, multi=True
        )
        expected = dns.message.make_query(qname, dns.rdatatype.A)
        expected.id = message.id
        self.assertEqual(message, expected)

    def test_multi_tsig_toobig_retry_with_same_context(self):
        # A frame that is too large for a 512-byte renderer after the
        # records are added must raise TooBig, roll the output back to the
        # pre-signature bytes, and leave the chain context reusable for a
        # shrunk replacement frame signed with the same context.
        qname = dns.name.from_text("foo.example")
        keyring = dns.tsigkeyring.from_text({"key": "12345678"})
        keyname = next(iter(keyring))

        # Common prefix frame; ctx=None starts the chain.
        r0 = dns.renderer.Renderer(flags=dns.flags.RD, max_size=65535)
        r0.add_question(qname, dns.rdatatype.A)
        r0.write_header()
        ctx = r0.add_multi_tsig(
            None,
            keyname,
            keyring[keyname],
            300,
            r0.id,
            0,
            b"",
            b"",
            dns.tsig.HMAC_SHA256,
        )
        w0 = r0.get_wire()

        # Records that fit in 512 bytes but leave no room for the TSIG RR.
        txt = '"' + "x" * 255 + '" "' + "y" * 150 + '"'
        big_rrset = dns.rdataset.from_text("in", "txt", 30, txt)
        r1 = dns.renderer.Renderer(flags=dns.flags.RD, max_size=512)
        r1.add_question(qname, dns.rdatatype.A)
        r1.add_rdataset(
            dns.renderer.ADDITIONAL, dns.name.from_text("big.example"), big_rrset
        )
        r1.write_header()
        pre_sign_wire = r1.get_wire()
        self.assertLessEqual(len(pre_sign_wire), 512)

        with self.assertRaises(dns.exception.TooBig):
            r1.add_multi_tsig(
                ctx,
                keyname,
                keyring[keyname],
                300,
                r1.id,
                0,
                b"",
                b"",
                dns.tsig.HMAC_SHA256,
            )

        # The failed signing left the renderer output at the pre-sign bytes
        # and did not consume the context.
        self.assertEqual(r1.get_wire(), pre_sign_wire)

        # Shrink the frame (drop the oversized record) and retry with the
        # exact same context.
        r2 = dns.renderer.Renderer(flags=dns.flags.RD, max_size=512)
        r2.add_question(qname, dns.rdatatype.A)
        r2.write_header()
        ctx = r2.add_multi_tsig(
            ctx,
            keyname,
            keyring[keyname],
            300,
            r2.id,
            0,
            b"",
            b"",
            dns.tsig.HMAC_SHA256,
        )
        w1 = r2.get_wire()
        self.assertLessEqual(len(w1), 512)

        # The receiver chains its own context and verifies both frames.
        m0 = dns.message.from_wire(w0, keyring=keyring, multi=True)
        m1 = dns.message.from_wire(
            w1, keyring=keyring, multi=True, tsig_ctx=m0.tsig_ctx
        )
        self.assertIsNotNone(m1.tsig_ctx)

    def test_going_backwards_fails(self):
        r = dns.renderer.Renderer(flags=dns.flags.QR, max_size=512)
        qname = dns.name.from_text("foo.example")
        r.add_question(qname, dns.rdatatype.A)
        r.add_edns(0, 0, 4096)
        rds = dns.rdataset.from_text("in", "a", 30, "10.0.0.1", "10.0.0.2")

        def bad():
            r.add_rdataset(dns.renderer.ANSWER, qname, rds)

        self.assertRaises(dns.exception.FormError, bad)

    def test_reservation(self):
        r = dns.renderer.Renderer(flags=dns.flags.QR, max_size=512)
        r.reserve(100)
        assert r.max_size == 412
        r.release_reserved()
        assert r.max_size == 512
        with self.assertRaises(ValueError):
            r.reserve(-1)
        with self.assertRaises(ValueError):
            r.reserve(513)
