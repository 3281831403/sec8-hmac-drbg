"""HMAC-DRBG (SP 800-90A) with a small, explicit reseed interval.

The generator keeps four pieces of state: the HMAC key ``K``, the value ``V``,
the number of requests served since the last reseed and the reseed counter.
Every public function is pure: it takes a state and returns a new one, so a
request that fails validation leaves the original state untouched.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_HASH = hashlib.sha256
_BLOCK = 32
_MAX_BYTES = 65536
_RESEED_INTERVAL = 16
_MAX_ENTROPY = 128
_MAX_ADDITIONAL = 64
_MAX_RESEED_COUNTER = 2 ** 32 - 1
_STATE_TEXT = re.compile(
    r"^drbg1 K=([0-9a-f]{64}) V=([0-9a-f]{64}) C=([0-9a-f]{8}) R=([0-9a-f]{8})\Z"
)


def _hmac(key, data):
    return hmac.new(key, data, _HASH).digest()


def _update(key, value, provided):
    """HMAC-DRBG Update on ``(K, V)`` using the provided material.

    The first round is domain-separated with ``0x00`` and always runs; when
    ``provided`` is non-empty a second round separated with ``0x01`` follows.
    Returns the new ``(key, value)`` pair without touching any state dict.
    """
    key = _hmac(key, value + b"\x00" + provided)
    value = _hmac(key, value)
    if provided:
        key = _hmac(key, value + b"\x01" + provided)
        value = _hmac(key, value)
    return key, value


def _check_entropy(entropy, minimum):
    if not isinstance(entropy, (bytes, bytearray)):
        raise ValueError("invalid entropy")
    entropy = bytes(entropy)
    if not (minimum <= len(entropy) <= _MAX_ENTROPY):
        raise ValueError("invalid entropy")
    return entropy


def _check_additional(additional):
    if not isinstance(additional, (bytes, bytearray)):
        raise ValueError("invalid additional input")
    additional = bytes(additional)
    if len(additional) > _MAX_ADDITIONAL:
        raise ValueError("invalid additional input")
    return additional


def instantiate(entropy, nonce, personalization=b""):
    """Create a fresh generator state from entropy, nonce and personalization.

    All three byte strings participate in the seed material: identical inputs
    reproduce the same state, while changing the nonce ("randomness") or the
    personalization string yields a different state.
    """
    entropy = _check_entropy(entropy, 32)
    nonce = _check_entropy(nonce, 8)
    personalization = _check_additional(personalization)
    key, value = _update(
        b"\x00" * _BLOCK,
        b"\x01" * _BLOCK,
        entropy + nonce + personalization,
    )
    return {"key": key, "value": value, "counter": 0, "reseed_counter": 1}


def reseed(state, entropy, additional=b""):
    """Mix fresh entropy into the state, reset the request counter and bump
    the reseed counter."""
    _check_state(state)
    entropy = _check_entropy(entropy, 32)
    additional = _check_additional(additional)
    # Domain-separated with a leading 0x01; binds the current internal value
    # together with the fresh entropy and any additional input.
    provided = b"\x01" + state["value"] + entropy + additional
    key, value = _update(state["key"], state["value"], provided)
    return {
        "key": key,
        "value": value,
        "counter": 0,
        "reseed_counter": state["reseed_counter"] + 1,
    }


def generate(state, length, additional=b""):
    """Produce ``length`` bytes (1..65536) and the successor state.

    Additional input is mixed into ``(K, V)`` once before any output block is
    taken and once again after the blocks have been produced. Output blocks
    iterate ``V = HMAC(K, V)``, so a request longer than one block advances
    the internal value block by block and never reuses a block. With empty
    additional input the post-output update still runs its single ``0x00``
    round, so ``(K, V)`` advances on every request.
    """
    _check_state(state)
    if type(length) is not int or not (1 <= length <= _MAX_BYTES):
        raise ValueError("invalid length")
    additional = _check_additional(additional)
    if reseed_required(state):
        raise ValueError("reseed required")

    key = state["key"]
    value = state["value"]

    # Mix additional input before taking output.
    if additional:
        key, value = _update(key, value, additional)

    output = bytearray()
    while len(output) < length:
        value = _hmac(key, value)
        output.extend(value)
    data = bytes(output[:length])

    # Mix additional input again after the output blocks. With empty
    # additional input this still runs the single 0x00 round.
    key, value = _update(key, value, additional)

    next_state = {
        "key": key,
        "value": value,
        "counter": state["counter"] + 1,
        "reseed_counter": state["reseed_counter"],
    }
    return next_state, data


def reseed_required(state):
    """Report whether the request counter has reached the reseed interval."""
    _check_state(state)
    return state["counter"] >= _RESEED_INTERVAL


def encode_state(state):
    """Render the generator state as fixed-width, lowercase canonical text."""
    _check_state(state)
    return "drbg1 K=%s V=%s C=%08x R=%08x" % (
        state["key"].hex(),
        state["value"].hex(),
        state["counter"],
        state["reseed_counter"],
    )


def decode_state(text):
    """Parse canonical state text and validate every field."""
    if not isinstance(text, str):
        raise ValueError("invalid state")
    match = _STATE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid state")
    state = {
        "key": bytes.fromhex(match.group(1)),
        "value": bytes.fromhex(match.group(2)),
        "counter": int(match.group(3), 16),
        "reseed_counter": int(match.group(4), 16),
    }
    _check_state(state)
    return state


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    key = state.get("key")
    value = state.get("value")
    if not isinstance(key, bytes) or len(key) != _BLOCK:
        raise ValueError("invalid state")
    if not isinstance(value, bytes) or len(value) != _BLOCK:
        raise ValueError("invalid state")
    counter = state.get("counter")
    reseed_counter = state.get("reseed_counter")
    if type(counter) is not int or not (0 <= counter <= _RESEED_INTERVAL):
        raise ValueError("invalid state")
    if type(reseed_counter) is not int or not (1 <= reseed_counter <= _MAX_RESEED_COUNTER):
        raise ValueError("invalid state")
    return state