"""TOTP two-factor authentication helpers (RFC 6238 / RFC 4226)."""

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import struct
import threading
import time
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

from frigate.const import (
    CONFIG_DIR,
    PASSWORD_HASH_ALGORITHM,
    TOTP_ENCRYPTION_KEY_ENV_VAR,
)
from frigate.util.ownership import chown_to_runtime

logger = logging.getLogger(__name__)

TOTP_PERIOD = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1
TOTP_ISSUER = "Frigate"
TOTP_ENCRYPTED_PREFIX = "enc1:"

RECOVERY_CODE_COUNT = 8
RECOVERY_CODE_ITERATIONS = 100_000
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

TOTP_MAX_ATTEMPTS = 5
TOTP_LOCKOUT_WINDOW_S = 300
MAX_TRACKED_TOTP_USERS = 1000


def generate_totp_secret() -> str:
    """Generate a random 160-bit Base32 TOTP shared secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def build_otpauth_uri(username: str, secret: str, issuer: str = TOTP_ISSUER) -> str:
    """Build an otpauth:// URI suitable for authenticator app QR codes."""
    encoded_issuer = quote(issuer, safe="")
    encoded_user = quote(username, safe="")
    return (
        f"otpauth://totp/{encoded_issuer}:{encoded_user}"
        f"?secret={secret}&issuer={encoded_issuer}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )


def _decode_base32_secret(secret: str) -> bytes:
    normalized = secret.strip().replace(" ", "").upper()
    padding = (-len(normalized)) % 8
    return base64.b32decode(normalized + ("=" * padding), casefold=True)


def _hotp(secret_bytes: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    counter_bytes = struct.pack(">Q", counter)
    digest = hmac.new(secret_bytes, counter_bytes, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def generate_totp_code(secret: str, timestamp: float | None = None) -> str:
    """Generate the 6-digit RFC 6238 TOTP code for the given timestamp."""
    ts = time.time() if timestamp is None else timestamp
    step = int(ts // TOTP_PERIOD)
    return _hotp(_decode_base32_secret(secret), step, TOTP_DIGITS)


def verify_totp_code(
    secret: str,
    code: str,
    *,
    last_step: int | None = None,
    timestamp: float | None = None,
    window: int = TOTP_WINDOW,
) -> int | None:
    """Verify a TOTP code within ±window steps with replay protection.

    Returns the matched time step integer on success, or None otherwise.
    """
    cleaned = re.sub(r"[\s-]", "", code or "")
    if len(cleaned) != TOTP_DIGITS or not cleaned.isdigit():
        return None

    try:
        secret_bytes = _decode_base32_secret(secret)
    except Exception:
        return None

    ts = time.time() if timestamp is None else timestamp
    current_step = int(ts // TOTP_PERIOD)

    for offset in range(-window, window + 1):
        step = current_step + offset
        if step < 0:
            continue
        if last_step is not None and step <= last_step:
            continue
        expected = _hotp(secret_bytes, step, TOTP_DIGITS)
        if secrets.compare_digest(expected, cleaned):
            return step

    return None


def _derive_fernet_key(raw: str) -> bytes:
    return base64.urlsafe_b64encode(hashlib.sha256(raw.encode("utf-8")).digest())


_totp_key_cache_lock = threading.Lock()
_totp_key_cache: tuple[tuple[str, str | None, int | None, int | None], bytes] | None = (
    None
)


def _stat_mtime_ns(path: str) -> int | None:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _load_or_create_totp_key() -> bytes | None:
    """Load a dedicated Fernet key for encrypting TOTP secrets at rest.

    Kept strictly separate from JWT_SECRET so rotating the JWT secret never
    breaks enrolled 2FA devices. Never generates an ephemeral key on failure.
    """
    global _totp_key_cache

    raw_env = os.environ.get(TOTP_ENCRYPTION_KEY_ENV_VAR)
    secret_file = os.path.join("/run/secrets", TOTP_ENCRYPTION_KEY_ENV_VAR)
    key_file = os.path.join(CONFIG_DIR, ".totp_key")
    cache_key = (
        key_file,
        raw_env,
        _stat_mtime_ns(secret_file),
        _stat_mtime_ns(key_file),
    )

    with _totp_key_cache_lock:
        if _totp_key_cache is not None and _totp_key_cache[0] == cache_key:
            return _totp_key_cache[1]

    loaded: bytes | None = None
    if raw_env:
        loaded = _derive_fernet_key(raw_env.strip())
    elif os.path.isfile(secret_file):
        try:
            with open(secret_file) as f:
                raw_secret = f.read().strip()
            if raw_secret:
                loaded = _derive_fernet_key(raw_secret)
        except OSError:
            logger.warning("Unable to read TOTP encryption key from %s", secret_file)

    if loaded is None and os.path.isfile(key_file):
        try:
            with open(key_file, "rb") as f:
                key = f.read().strip()
            if key:
                loaded = key
            else:
                return None
        except OSError:
            logger.warning("Unable to read TOTP encryption key from %s", key_file)
            return None

    if loaded is None:
        new_key = Fernet.generate_key()
        try:
            fd = os.open(
                key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            with os.fdopen(fd, "wb") as f:
                f.write(new_key)
            chown_to_runtime(key_file)
            loaded = new_key
        except FileExistsError:
            try:
                with open(key_file, "rb") as f:
                    key = f.read().strip()
                loaded = key or None
            except OSError:
                logger.warning(
                    "Unable to read existing TOTP encryption key at %s", key_file
                )
                return None
        except OSError:
            logger.warning(
                "Unable to write TOTP encryption key to %s; 2FA setup will fail until the key is writable or %s is configured.",
                key_file,
                TOTP_ENCRYPTION_KEY_ENV_VAR,
            )
            return None

    if loaded is not None:
        updated_key = (
            key_file,
            raw_env,
            _stat_mtime_ns(secret_file),
            _stat_mtime_ns(key_file),
        )
        with _totp_key_cache_lock:
            _totp_key_cache = (updated_key, loaded)

    return loaded


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a TOTP secret with the dedicated Fernet key.

    Fails closed if the key cannot be loaded or created so 2FA secrets are never
    stored in plaintext.
    """
    key = _load_or_create_totp_key()
    if key is None:
        raise RuntimeError(
            "TOTP encryption key is unavailable; refusing to store unencrypted TOTP secret"
        )
    token = Fernet(key).encrypt(secret.encode("ascii")).decode("ascii")
    return f"{TOTP_ENCRYPTED_PREFIX}{token}"


def decrypt_totp_secret(stored: str) -> str:
    """Decrypt a stored TOTP secret, supporting legacy/unencrypted values."""
    if not stored.startswith(TOTP_ENCRYPTED_PREFIX):
        return stored

    key = _load_or_create_totp_key()
    if key is None:
        raise ValueError("TOTP encryption key is unavailable")

    payload = stored[len(TOTP_ENCRYPTED_PREFIX) :].encode("ascii")
    try:
        return Fernet(key).decrypt(payload).decode("ascii")
    except InvalidToken as exc:
        raise ValueError("Failed to decrypt TOTP secret") from exc


def _normalize_recovery_code(code: str) -> str:
    return re.sub(r"[\s-]", "", code or "").upper()


def _hash_recovery_code(
    normalized_code: str,
    salt: str | None = None,
    iterations: int = RECOVERY_CODE_ITERATIONS,
) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        normalized_code.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    b64_hash = base64.b64encode(digest).decode("ascii").strip()
    return f"{PASSWORD_HASH_ALGORITHM}${iterations}${salt}${b64_hash}"


def _verify_recovery_code_hash(normalized_code: str, stored_hash: str) -> bool:
    if (stored_hash or "").count("$") != 3:
        return False
    algorithm, iterations_str, salt, _ = stored_hash.split("$", 3)
    if algorithm != PASSWORD_HASH_ALGORITHM:
        return False
    try:
        iterations = int(iterations_str)
    except ValueError:
        return False
    candidate = _hash_recovery_code(normalized_code, salt, iterations)
    return secrets.compare_digest(stored_hash, candidate)


def generate_recovery_codes(
    count: int = RECOVERY_CODE_COUNT,
) -> tuple[list[str], list[str]]:
    """Generate one-time recovery codes and their PBKDF2-SHA256 hashes."""
    plaintext_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
        formatted = f"{raw[:5]}-{raw[5:]}"
        plaintext_codes.append(formatted)
        hashed_codes.append(_hash_recovery_code(raw))
    return plaintext_codes, hashed_codes


def consume_recovery_code(
    code: str, stored_hashes: list[str] | None
) -> tuple[bool, list[str]]:
    """Verify and consume a single-use recovery code.

    Returns (matched, remaining_hashes).
    """
    hashes = list(stored_hashes or [])
    normalized = _normalize_recovery_code(code)
    if len(normalized) != 10 or not hashes:
        return False, hashes

    matched_index: int | None = None
    for idx, stored_hash in enumerate(hashes):
        if (
            _verify_recovery_code_hash(normalized, stored_hash)
            and matched_index is None
        ):
            matched_index = idx

    if matched_index is None:
        return False, hashes

    remaining = [h for idx, h in enumerate(hashes) if idx != matched_index]
    return True, remaining


class TotpAttemptTracker:
    """Thread-safe per-user sliding window tracker for failed 2FA attempts."""

    def __init__(
        self,
        max_attempts: int = TOTP_MAX_ATTEMPTS,
        window_seconds: int = TOTP_LOCKOUT_WINDOW_S,
        max_users: int = MAX_TRACKED_TOTP_USERS,
    ) -> None:
        self._lock = threading.Lock()
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._max_users = max_users
        self._attempts: dict[str, list[float]] = {}

    def _prune(self, username: str, now: float) -> list[float]:
        cutoff = now - self._window_seconds
        recent = [ts for ts in self._attempts.get(username, []) if ts > cutoff]
        if recent:
            self._attempts.pop(username, None)
            self._attempts[username] = recent
        else:
            self._attempts.pop(username, None)
        return recent

    def _evict_if_full(self, now: float) -> None:
        if len(self._attempts) < self._max_users:
            return
        cutoff = now - self._window_seconds
        expired = [
            key
            for key, timestamps in self._attempts.items()
            if not any(ts > cutoff for ts in timestamps)
        ]
        for key in expired:
            del self._attempts[key]
        while len(self._attempts) >= self._max_users:
            oldest = next(iter(self._attempts))
            del self._attempts[oldest]

    def is_locked(self, username: str, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        with self._lock:
            return len(self._prune(username, ts)) >= self._max_attempts

    def try_acquire(self, username: str, now: float | None = None) -> bool:
        """Atomically check lockout and reserve one attempt slot if unlocked."""
        ts = time.time() if now is None else now
        with self._lock:
            recent = self._prune(username, ts)
            if len(recent) >= self._max_attempts:
                return False
            if username not in self._attempts:
                self._evict_if_full(ts)
            recent.append(ts)
            self._attempts.pop(username, None)
            self._attempts[username] = recent
            return True

    def release_one(self, username: str, ts: float) -> None:
        """Release a single previously reserved attempt timestamp."""
        with self._lock:
            timestamps = self._attempts.get(username)
            if not timestamps:
                return
            try:
                timestamps.remove(ts)
            except ValueError:
                return
            if not timestamps:
                del self._attempts[username]

    def record_failure(self, username: str, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        with self._lock:
            recent = self._prune(username, ts)
            if username not in self._attempts:
                self._evict_if_full(ts)
            recent.append(ts)
            self._attempts.pop(username, None)
            self._attempts[username] = recent

    def reset(self, username: str) -> None:
        with self._lock:
            self._attempts.pop(username, None)


class ConsumedChallengeStore:
    """Thread-safe bounded store of consumed single-use TOTP challenge nonces."""

    def __init__(self, max_entries: int = 10000) -> None:
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._consumed: dict[str, int] = {}

    def _prune(self, now: int) -> None:
        expired = [jti for jti, exp in self._consumed.items() if exp <= now]
        for jti in expired:
            del self._consumed[jti]

    def is_consumed(self, jti: str, now: float | None = None) -> bool:
        """Return True if jti is currently recorded as consumed (O(1) lazy expiry)."""
        if not jti:
            return False
        ts = int(time.time() if now is None else now)
        with self._lock:
            exp = self._consumed.get(jti)
            if exp is None:
                return False
            if exp <= ts:
                del self._consumed[jti]
                return False
            return True

    def consume(self, jti: str, exp: int, now: float | None = None) -> bool:
        """Mark jti as consumed. Returns True only if not previously consumed."""
        if not jti:
            return False
        ts = int(time.time() if now is None else now)
        with self._lock:
            self._prune(ts)
            if jti in self._consumed:
                return False
            while len(self._consumed) >= self._max_entries:
                oldest = next(iter(self._consumed))
                del self._consumed[oldest]
            self._consumed[jti] = exp
            return True


class RevokedTokenStore:
    """Thread-safe bounded store of revoked JWT SHA-256 digests until expiry."""

    def __init__(self, max_entries: int = 10000) -> None:
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._revoked: dict[str, int] = {}
        self._truncated = False
        self._last_rehydrate: float = 0.0

    def _prune(self, now: int) -> None:
        expired = [digest for digest, exp in self._revoked.items() if exp <= now]
        for digest in expired:
            del self._revoked[digest]

    def load_from_db(self, now: float | None = None) -> None:
        """Hydrate unexpired revocations from SQLite and delete expired rows."""
        ts = int(time.time() if now is None else now)
        try:
            from frigate.models import RevokedToken

            if getattr(RevokedToken._meta, "database", None) is None:
                return

            RevokedToken.delete().where(RevokedToken.expires_at <= ts).execute()
            rows = list(
                RevokedToken.select(RevokedToken.token_digest, RevokedToken.expires_at)
                .where(RevokedToken.expires_at > ts)
                .order_by(RevokedToken.expires_at.desc())
                .limit(self._max_entries + 1)
            )
            truncated = len(rows) > self._max_entries
            loaded = {
                row.token_digest: int(row.expires_at)
                for row in rows[: self._max_entries]
            }
        except Exception:
            logger.warning(
                "Failed to load persisted revoked JWTs from SQLite", exc_info=True
            )
            return

        with self._lock:
            self._prune(ts)
            self._revoked.update(loaded)
            self._truncated = truncated
            self._last_rehydrate = float(ts)

    def revoke(self, token_digest: str, exp: int, now: float | None = None) -> None:
        if not token_digest:
            return
        ts = int(time.time() if now is None else now)
        if exp <= ts:
            return
        with self._lock:
            self._prune(ts)
            while len(self._revoked) >= self._max_entries:
                oldest = next(iter(self._revoked))
                del self._revoked[oldest]
                self._truncated = True
            self._revoked[token_digest] = exp

        try:
            from frigate.models import RevokedToken

            if getattr(RevokedToken._meta, "database", None) is None:
                return

            RevokedToken.insert(
                token_digest=token_digest, expires_at=int(exp)
            ).on_conflict_replace().execute()
        except Exception as exc:
            logger.warning("Failed to persist revoked JWT digest to SQLite: %s", exc)

    def is_revoked(self, token_digest: str, now: float | None = None) -> bool:
        if not token_digest:
            return False
        ts = int(time.time() if now is None else now)
        with self._lock:
            exp = self._revoked.get(token_digest)
            if exp is not None:
                if exp <= ts:
                    del self._revoked[token_digest]
                    return False
                return True
            check_db = self._truncated
            should_rehydrate = check_db and (ts - self._last_rehydrate >= 60)

        if not check_db:
            return False

        if should_rehydrate:
            self.load_from_db(ts)
            with self._lock:
                exp = self._revoked.get(token_digest)
                if exp is not None:
                    if exp <= ts:
                        del self._revoked[token_digest]
                        return False
                    return True
                if not self._truncated:
                    return False

        try:
            from frigate.models import RevokedToken

            if getattr(RevokedToken._meta, "database", None) is None:
                return False

            row = RevokedToken.get_or_none(RevokedToken.token_digest == token_digest)
            if row is None:
                return False
            db_exp = int(row.expires_at)
            if db_exp <= ts:
                RevokedToken.delete().where(
                    RevokedToken.token_digest == token_digest
                ).execute()
                return False
            return True
        except Exception:
            logger.warning(
                "Failed to check persisted revoked JWT in SQLite", exc_info=True
            )
            return False
