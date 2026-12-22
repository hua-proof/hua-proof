"""Native Python port of the trust core of the local identity library (reference: JavaScript ``library/``)."""
from ._codec import InputError, ROLES
from .proof import Ed25519Identity, Expected, Pin, Proof, Verdict, read_packet
from .pq import MlDsa65Identity, PqPin, import_pq_public_key, pq_fingerprint, verify_pq
from .composite import CompositeIdentity, CompositePin, import_composite_public_key, verify_composite
from .journal import read_checkpoint, verify_journal_export
from .state import ClockRewindError, ReplayStore, Verifier
from .trust import (TrustDocument, TrustEntry, TrustRealm, create_trust_document, managed_audience,
                    sign_managed_packet, sign_trust_document)

__all__ = [
    "InputError", "ROLES", "Ed25519Identity", "Expected", "Pin", "Proof", "Verdict", "read_packet",
    "MlDsa65Identity", "PqPin", "import_pq_public_key", "pq_fingerprint", "verify_pq",
    "CompositeIdentity", "CompositePin", "import_composite_public_key", "verify_composite",
    "ClockRewindError", "ReplayStore", "Verifier", "read_checkpoint", "verify_journal_export",
    "TrustDocument", "TrustEntry", "TrustRealm", "create_trust_document", "managed_audience",
    "sign_managed_packet", "sign_trust_document",
]
