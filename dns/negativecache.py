# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Compatibility namespace for the verified negative-proof cache."""

from dns.proofcache import (
    ImportReport,
    NegativeCache,
    NegativeProofCache,
    NSECProofCache,
    ProofCache,
    ProofDecision,
)

__all__ = [
    "ImportReport",
    "NegativeCache",
    "NegativeProofCache",
    "NSECProofCache",
    "ProofCache",
    "ProofDecision",
]
