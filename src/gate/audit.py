"""Keyed audit digests, DSSE signing and audit-log verification (``SPEC.md`` §19.1-§19.3).

Every digest that ``audit.jsonl`` derives from event content is a keyed HMAC-SHA256, so short,
guessable actions cannot be confirmed by hashing candidates. With ``audit.sign: true`` each
in-toto Statement v1 is wrapped in a DSSE envelope signed with Ed25519 over the DSSE v1
pre-authentication encoding (PAE). ``cryptography`` is optional (the ``audit-sign`` extra) and
imported only when signing or verifying.

Neither the HMAC key nor the signing key is ever logged, written to the audit log, printed, or
put in an exception message.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import importlib
import json
import logging
import os
import secrets
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Annotated, Any, Final, cast

from pydantic import BaseModel, ConfigDict, Field

from gate import credentials
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.models import GateEvent

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

HMAC_KEY_ENV: Final = "GATE_AUDIT_HMAC_KEY"
KEYRING_SERVICE: Final = "gate-daemon"
HMAC_KEYRING_USER: Final = "audit-hmac-key"
SIGNING_KEYRING_USER: Final = "audit-signing-key"
MIN_HMAC_KEY_BYTES: Final = 32
IN_TOTO_STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"
DECISION_PREDICATE_TYPE: Final = "https://gate-framework.org/attestations/decision/v1"
DSSE_PAYLOAD_TYPE: Final = "application/vnd.in-toto+json"
PRIVATE_KEY_FILE: Final = "audit-signing.key"
PUBLIC_KEY_FILE: Final = "audit-signing.pub"
_ED25519_MODULE: Final = "cryptography.hazmat.primitives.asymmetric.ed25519"
_SERIALIZATION_MODULE: Final = "cryptography.hazmat.primitives.serialization"
_LOG: Final = logging.getLogger(__name__)

NonEmptyStr = Annotated[str, Field(min_length=1)]


class AuditSigningError(ValueError):
    """Audit signing cannot be set up; the daemon refuses to start (fail closed)."""


class AuditConfig(BaseModel):
    """Optional ``audit:`` block of ``gate.yaml`` (``SPEC.md`` §19.2).

    Attributes
    ----------
    sign : bool
        Write every ``audit.jsonl`` line as a signed DSSE envelope.
    key_env : str
        Environment variable holding the PEM Ed25519 private key.
    key_file : str or None
        Path of a PEM Ed25519 private key file; takes precedence over ``key_env``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    sign: bool = False
    key_env: NonEmptyStr = "GATE_AUDIT_SIGNING_KEY"
    key_file: NonEmptyStr | None = None

    @classmethod
    def from_config(cls, block: Any) -> AuditConfig:
        """Validate the ``audit:`` block of a parsed ``gate.yaml``.

        Parameters
        ----------
        block : Any
            The block, or ``None`` when absent (all defaults).

        Returns
        -------
        AuditConfig
            The validated configuration.

        Raises
        ------
        ValueError
            If the block is not a mapping or has an unknown or mistyped key.
        """
        if block is None:
            return cls()
        if not isinstance(block, Mapping):
            raise ValueError("audit must be a mapping")
        return cls.model_validate(dict(block))


def _keystore_lookup(keystore: KeyStore | None, username: str) -> str | None:
    """Read a keyring entry; an unusable keyring counts as "not found"."""
    try:
        store = keystore if keystore is not None else credentials.default_keystore()
        return store.get_password(KEYRING_SERVICE, username)
    except KeyringUnavailableError:
        return None
    except Exception as exc:  # a broken backend must not take the daemon down
        _LOG.warning("audit: keyring lookup failed (%s)", type(exc).__name__)
        return None


def resolve_hmac_key(
    *, environ: Mapping[str, str] | None = None, keystore: KeyStore | None = None
) -> bytes:
    """Resolve the audit HMAC key: environment, then OS keyring, then an ephemeral key.

    Parameters
    ----------
    environ : Mapping[str, str] or None
        Environment to read ``GATE_AUDIT_HMAC_KEY`` from (default: ``os.environ``).
    keystore : KeyStore or None
        Keyring override (default: ``gate.credentials.default_keystore()``).

    Returns
    -------
    bytes
        A key of at least 32 bytes.

    Raises
    ------
    ValueError
        If a configured key is shorter than 32 bytes (the key itself is never included).
    """
    env = os.environ if environ is None else environ
    configured = env.get(HMAC_KEY_ENV)
    if configured:
        source = HMAC_KEY_ENV
    else:
        configured = _keystore_lookup(keystore, HMAC_KEYRING_USER)
        source = f"keyring entry {KEYRING_SERVICE}/{HMAC_KEYRING_USER}"
    if configured:
        key = configured.encode("utf-8")
        if len(key) < MIN_HMAC_KEY_BYTES:
            raise ValueError(
                f"audit HMAC key from {source} must be at least {MIN_HMAC_KEY_BYTES} bytes"
                + ("" if source == HMAC_KEY_ENV else f" (set {HMAC_KEY_ENV} to override)")
            )
        return key
    _LOG.warning(
        "audit: no %s and no keyring entry; using an ephemeral per-process HMAC key, so "
        "audit digests are not comparable across restarts",
        HMAC_KEY_ENV,
    )
    return secrets.token_bytes(MIN_HMAC_KEY_BYTES)


def hmac_hex(key: bytes, data: bytes) -> str:
    """Return the HMAC-SHA256 hex digest of ``data`` under ``key``.

    Parameters
    ----------
    key : bytes
        HMAC key.
    data : bytes
        Message.

    Returns
    -------
    str
        Lower-case hex digest.
    """
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def line_digest(line: str) -> str:
    """Return the chain digest of one serialized audit line.

    Parameters
    ----------
    line : str
        The line exactly as written, without its trailing newline.

    Returns
    -------
    str
        ``"sha256:<64 hex>"``.
    """
    return "sha256:" + hashlib.sha256(line.encode("utf-8")).hexdigest()


def event_digest(event: GateEvent, key: bytes) -> str:
    """Return the keyed digest that binds an audit statement to ``event``.

    Parameters
    ----------
    event : GateEvent
        Evaluated event.
    key : bytes
        Audit HMAC key.

    Returns
    -------
    str
        HMAC-SHA256 hex of the canonical JSON of the event identity and payload.
    """
    canonical = json.dumps(
        {
            "session_id": event.session_id,
            "hook_stage": event.hook_stage,
            "actor": event.actor,
            "action": event.action,
            "payload": event.payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hmac_hex(key, canonical.encode())


def pae(payload_type: str, payload: bytes) -> bytes:
    """Return the DSSE v1 pre-authentication encoding of a payload.

    Parameters
    ----------
    payload_type : str
        DSSE ``payloadType``.
    payload : bytes
        Serialized payload.

    Returns
    -------
    bytes
        ``"DSSEv1" SP len(type) SP type SP len(body) SP body`` (decimal byte lengths).
    """
    encoded_type = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(encoded_type), encoded_type, len(payload), payload)


def _crypto() -> tuple[ModuleType, ModuleType]:
    """Import ``cryptography``'s Ed25519 and serialization modules, or fail closed."""
    try:
        return (
            importlib.import_module(_ED25519_MODULE),
            importlib.import_module(_SERIALIZATION_MODULE),
        )
    except ImportError:
        raise AuditSigningError(
            "audit signing needs the 'cryptography' package: pip install 'gate-daemon[audit-sign]'"
        ) from None


def _raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    serialization = _crypto()[1]
    raw: bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return raw


def key_id(public_key: Ed25519PublicKey) -> str:
    """Return the DSSE ``keyid`` of a public key: SHA-256 hex of its raw 32 bytes.

    Parameters
    ----------
    public_key : Ed25519PublicKey
        Verification key.

    Returns
    -------
    str
        Lower-case hex digest.
    """
    return hashlib.sha256(_raw_public_bytes(public_key)).hexdigest()


class DsseSigner:
    """Sign audit statements as DSSE envelopes with an Ed25519 key.

    Parameters
    ----------
    private_key : Ed25519PrivateKey
        Signing key; it is held in memory only.
    """

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self.keyid = key_id(private_key.public_key())

    def __repr__(self) -> str:
        """Describe the signer by key id only."""
        return f"DsseSigner(keyid={self.keyid!r})"

    def envelope(self, payload: bytes) -> dict[str, Any]:
        """Wrap a serialized in-toto statement in a signed DSSE envelope.

        Parameters
        ----------
        payload : bytes
            Canonical JSON of the statement.

        Returns
        -------
        dict[str, Any]
            ``{"payloadType", "payload", "signatures": [{"keyid", "sig"}]}``.
        """
        signature = self._private_key.sign(pae(DSSE_PAYLOAD_TYPE, payload))
        return {
            "payloadType": DSSE_PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [
                {"keyid": self.keyid, "sig": base64.b64encode(signature).decode("ascii")}
            ],
        }


def _load_private_key(pem: bytes, source: str) -> Ed25519PrivateKey:
    ed25519, serialization = _crypto()
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except Exception as exc:  # ValueError, TypeError, UnsupportedAlgorithm ...
        raise AuditSigningError(
            f"audit signing key from {source} is not a valid unencrypted PEM private key "
            f"({type(exc).__name__})"
        ) from None
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise AuditSigningError(f"audit signing key from {source} is not an Ed25519 key")
    return cast("Ed25519PrivateKey", key)


def _load_key_file(path: Path, source: str) -> Ed25519PrivateKey:
    try:
        pem = path.expanduser().read_bytes()
    except OSError as exc:
        raise AuditSigningError(
            f"cannot read the audit signing key file ({type(exc).__name__})"
        ) from None
    return _load_private_key(pem, source)


def _signing_key(
    config: AuditConfig, env: Mapping[str, str], keystore: KeyStore | None
) -> tuple[Ed25519PrivateKey, Path | None]:
    """Load the configured private key and the file it came from (``None`` if not a file)."""
    if config.key_file is not None:
        path = Path(config.key_file).expanduser()
        return _load_key_file(path, "audit.key_file"), path
    from_env = env.get(config.key_env)
    if from_env:
        return _load_private_key(from_env.encode("utf-8"), config.key_env), None
    from_keyring = _keystore_lookup(keystore, SIGNING_KEYRING_USER)
    if from_keyring:
        source = f"keyring entry {KEYRING_SERVICE}/{SIGNING_KEYRING_USER}"
        return _load_private_key(from_keyring.encode("utf-8"), source), None
    raise AuditSigningError(
        "audit.sign is true but no audit signing key was found: set audit.key_file, "
        f"${config.key_env}, or keyring entry {KEYRING_SERVICE}/{SIGNING_KEYRING_USER} "
        "(create one with 'gate audit-keygen')"
    )


def load_signer(
    config: AuditConfig,
    *,
    environ: Mapping[str, str] | None = None,
    keystore: KeyStore | None = None,
) -> DsseSigner | None:
    """Build the audit signer for ``config``, failing closed when signing is impossible.

    Parameters
    ----------
    config : AuditConfig
        Validated ``audit:`` block.
    environ : Mapping[str, str] or None
        Environment to read ``config.key_env`` from (default: ``os.environ``).
    keystore : KeyStore or None
        Keyring override (default: ``gate.credentials.default_keystore()``).

    Returns
    -------
    DsseSigner or None
        ``None`` when ``config.sign`` is false.

    Raises
    ------
    AuditSigningError
        If ``cryptography`` is missing, no signing key is found, or the key is invalid.
    """
    if not config.sign:
        return None
    _crypto()
    env = os.environ if environ is None else environ
    return DsseSigner(_signing_key(config, env, keystore)[0])


def _public_pem(public_key: Ed25519PublicKey) -> bytes:
    serialization = _crypto()[1]
    pem: bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem


def resolve_public_key(
    config: AuditConfig,
    *,
    key_file: Path | None = None,
    environ: Mapping[str, str] | None = None,
    keystore: KeyStore | None = None,
) -> tuple[bytes, str | None]:
    """Return the audit verification key as ``gate audit-keygen`` writes it (``SPEC.md`` §25.5).

    Parameters
    ----------
    config : AuditConfig
        Effective ``audit:`` block (``GATE_AUDIT_SIGN`` already applied); ignored when
        ``key_file`` is given.
    key_file : Path or None
        Explicit private key file (``gate audit pubkey --key-file``); signing need not be on.
    environ : Mapping[str, str] or None
        Environment to read ``config.key_env`` from (default: ``os.environ``).
    keystore : KeyStore or None
        Keyring override (default: ``gate.credentials.default_keystore()``).

    Returns
    -------
    tuple[bytes, str or None]
        The SubjectPublicKeyInfo PEM, and a warning when a stale sibling ``.pub`` was
        ignored. A sibling that holds the loaded key's public half is returned verbatim.
        No private key material is ever returned.

    Raises
    ------
    AuditSigningError
        If signing is disabled (without ``key_file``), no key is found, or it is invalid.
    """
    _crypto()
    env = os.environ if environ is None else environ
    path: Path | None
    if key_file is not None:
        private_key, path = _load_key_file(key_file, "--key-file"), key_file.expanduser()
    elif not config.sign:
        raise AuditSigningError(
            "audit signing is not enabled (audit.sign is false and GATE_AUDIT_SIGN is unset); "
            "run 'gate audit enable' or pass --key-file"
        )
    else:
        private_key, path = _signing_key(config, env, keystore)
    derived = _public_pem(private_key.public_key())
    if path is None:
        return derived, None
    sibling = path.with_suffix(".pub")
    if not sibling.exists():
        return derived, None
    try:
        stored = sibling.read_bytes()
        matches = _raw_public_bytes(load_public_key(stored)) == _raw_public_bytes(
            private_key.public_key()
        )
    except (OSError, AuditSigningError):
        matches = False
    if matches:
        return stored, None
    return derived, f"ignoring stale {sibling}: it does not hold this signing key's public half"


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 audit signing key pair.

    Returns
    -------
    tuple[bytes, bytes]
        ``(private PKCS#8 PEM, public SubjectPublicKeyInfo PEM)``.

    Raises
    ------
    AuditSigningError
        If ``cryptography`` is not installed.
    """
    ed25519, serialization = _crypto()
    private_key = ed25519.Ed25519PrivateKey.generate()
    private_pem: bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem: bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    """Load an Ed25519 verification key from PEM.

    Parameters
    ----------
    pem : bytes
        SubjectPublicKeyInfo PEM.

    Returns
    -------
    Ed25519PublicKey
        The verification key.

    Raises
    ------
    AuditSigningError
        If ``cryptography`` is missing or the PEM is not an Ed25519 public key.
    """
    ed25519, serialization = _crypto()
    try:
        key = serialization.load_pem_public_key(pem)
    except Exception as exc:
        raise AuditSigningError(f"invalid public key PEM ({type(exc).__name__})") from None
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise AuditSigningError("public key is not an Ed25519 key")
    return cast("Ed25519PublicKey", key)


def _verify_line(
    line: str, public_key: Ed25519PublicKey, expected_keyid: str
) -> tuple[str | None, dict[str, Any] | None]:
    """Return ``(reason, None)`` for a bad line, or ``(None, statement)`` for an authentic one."""
    if not line.strip():
        return "empty line", None
    try:
        envelope = json.loads(line)
    except json.JSONDecodeError:
        return "not valid JSON", None
    if not isinstance(envelope, dict):
        return "not a DSSE envelope", None
    if "_type" in envelope and "signatures" not in envelope:
        return "unsigned in-toto statement (no DSSE envelope)", None
    payload_type = envelope.get("payloadType")
    encoded = envelope.get("payload")
    signatures = envelope.get("signatures")
    if payload_type != DSSE_PAYLOAD_TYPE:
        return f"payloadType is not {DSSE_PAYLOAD_TYPE}", None
    if not isinstance(encoded, str):
        return "payload is missing", None
    try:
        payload = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return "payload is not valid base64", None
    if not isinstance(signatures, list) or not signatures:
        return "no signatures", None
    message = pae(DSSE_PAYLOAD_TYPE, payload)
    if not any(_signature_ok(entry, public_key, expected_keyid, message) for entry in signatures):
        return "no valid signature for this public key", None
    try:
        statement = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return "signed payload is not JSON", None
    if not isinstance(statement, dict) or statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        return "signed payload is not an in-toto Statement v1", None
    if statement.get("predicateType") != DECISION_PREDICATE_TYPE:
        return f"predicateType is not {DECISION_PREDICATE_TYPE}", None
    return None, statement


def _signature_ok(
    entry: Any, public_key: Ed25519PublicKey, expected_keyid: str, message: bytes
) -> bool:
    if not isinstance(entry, dict) or entry.get("keyid") != expected_keyid:
        return False
    encoded = entry.get("sig")
    if not isinstance(encoded, str):
        return False
    try:
        public_key.verify(base64.b64decode(encoded, validate=True), message)
    except Exception:  # InvalidSignature, binascii.Error
        return False
    return True


def verify_audit_file(path: Path, public_key_pem: bytes) -> tuple[int, list[str]]:
    """Verify every line of a signed ``audit.jsonl``.

    Each line must carry a valid signature and an intact hash-chain link (``seq`` and
    ``prev_digest``), so deleted, reordered or spliced lines are reported. Truncation strictly
    from the tail is not detectable without an external checkpoint (``SPEC.md`` §19.3).

    Parameters
    ----------
    path : Path
        Audit log location.
    public_key_pem : bytes
        Ed25519 verification key (SubjectPublicKeyInfo PEM).

    Returns
    -------
    tuple[int, list[str]]
        Number of verified lines, and one ``"line N: reason"`` per failing line (an empty
        log yields a single failure).

    Raises
    ------
    AuditSigningError
        If ``cryptography`` is missing or the public key is invalid.
    OSError
        If the log cannot be read.
    """
    public_key = load_public_key(public_key_pem)
    expected_keyid = key_id(public_key)
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return 0, ["audit log is empty"]
    verified = 0
    failures: list[str] = []
    previous_seq: int | None = None  # seq of line N-1 if it was authentic, else None
    for number, line in enumerate(lines, start=1):
        reason, statement = _verify_line(line, public_key, expected_keyid)
        seq: int | None = None
        if statement is not None:
            seq, reason = _check_link(
                statement, number, lines[number - 2] if number > 1 else None, previous_seq
            )
        if reason is None:
            verified += 1
        else:
            failures.append(f"line {number}: {reason}")
        previous_seq = seq if statement is not None else None
    return verified, failures


def _statement_of(line: str) -> dict[str, Any] | None:
    """Decode the statement of a signed or unsigned line without checking any signature."""
    try:
        record = json.loads(line)
        if isinstance(record, dict) and isinstance(record.get("payload"), str):
            record = json.loads(base64.b64decode(record["payload"], validate=True))
    except (ValueError, RecursionError):  # includes binascii.Error and UnicodeDecodeError
        return None
    return record if isinstance(record, dict) else None


def verify_audit_chain(path: Path) -> tuple[int, list[str]]:
    """Check only the hash chain of an ``audit.jsonl``, signed or not (``SPEC.md`` §29.5).

    Without signatures this shows accidental damage and removed or reordered lines, not a
    deliberate rewrite of the whole file.

    Parameters
    ----------
    path : Path
        Audit log location.

    Returns
    -------
    tuple[int, list[str]]
        Number of chained lines, and one ``"line N: reason"`` per failing line.

    Raises
    ------
    OSError
        If the log cannot be read.
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        return 0, ["audit log is empty"]
    chained = 0
    failures: list[str] = []
    previous_seq: int | None = None
    for number, line in enumerate(lines, start=1):
        statement = _statement_of(line)
        if statement is None:
            failures.append(f"line {number}: not a decodable audit statement")
            previous_seq = None
            continue
        previous = lines[number - 2] if number > 1 else None
        previous_seq, reason = _check_link(statement, number, previous, previous_seq)
        if reason is None:
            chained += 1
        else:
            failures.append(f"line {number}: {reason}")
    return chained, failures


def _check_link(
    statement: dict[str, Any],
    number: int,
    previous_line: str | None,
    previous_seq: int | None,
) -> tuple[int | None, str | None]:
    """Check one authentic statement's chain link; return ``(seq, reason or None)``.

    The link to line N-1 is checked only when line N-1 was itself authentic
    (``previous_seq`` is set): a forged or malformed line is reported once, on its own line.
    """
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return None, "chain broken: predicate is missing"
    seq = predicate.get("seq")
    prev_digest = predicate.get("prev_digest")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        return None, "chain broken: seq is missing or invalid"
    if previous_line is None:
        if seq != 1 or prev_digest is not None:
            return seq, f"chain broken: first line has seq {seq} (expected 1, prev_digest null)"
        return seq, None
    if previous_seq is None:
        return seq, None
    if prev_digest != line_digest(previous_line):
        return seq, f"chain broken: prev_digest does not match line {number - 1}"
    if seq != previous_seq + 1:
        return seq, f"chain broken: seq {seq} does not follow {previous_seq}"
    return seq, None
