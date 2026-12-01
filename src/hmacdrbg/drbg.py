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
_STATE_TEXT = re.compile(
    r"^drbg1 K=([0-9a-f]{1,64}) V=([0-9a-f]{1,64}) C=([0-9a-f]{1,8}) R=([0-9a-f]{1,8})\Z"
)


def _hmac(key, data):
    return hmac.new(key, data, _HASH).digest()


def _update(state, provided):
    key = state["key"]
    value = state["value"]
    key = _hmac(key, value + b"\x01" + provided)
    value = _hmac(key, value)
    if provided:
        key = _hmac(key, value + b"\x00" + provided)
        value = _hmac(key, value)
    return {"key": key, "value": value, "counter": 0, "reseed_counter": state["reseed_counter"]}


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
    """Create a fresh generator state from entropy, nonce and personalization."""
    entropy = _check_entropy(entropy, 32)
    nonce = _check_entropy(nonce, 8)
    personalization = _check_additional(personalization)
    base = {"key": b"\x01" * _BLOCK, "value": b"\x00" * _BLOCK, "counter": 0, "reseed_counter": 1}
    seeded = _update(base, entropy + nonce)
    return {"key": seeded["key"], "value": seeded["value"], "counter": 0, "reseed_counter": 1}


def reseed(state, entropy, additional=b""):
    """Mix fresh entropy into the state and reset the request counter."""
    _check_state(state)
    entropy = _check_entropy(entropy, 32)
    additional = _check_additional(additional)
    material = state["value"] + entropy + additional
    seeded = _update(state, material)
    return {
        "key": seeded["key"],
        "value": seeded["value"],
        "counter": 0,
        "reseed_counter": 0,
    }


def generate(state, length, additional=b""):
    """Produce ``length`` bytes and the updated state."""
    _check_state(state)
    if type(length) is not int or not (1 <= length <= _MAX_BYTES):
        raise ValueError("invalid length")
    additional = _check_additional(additional)
    if reseed_required(state):
        raise ValueError("reseed required")
    working = state
    key = working["key"]
    value = working["value"]
    output = bytearray()
    while len(output) < length:
        value = _hmac(key, value)
        output.extend(value)
    if additional:
        key = _hmac(key, value + b"\x00" + additional)
        value = _hmac(key, value)
    if additional:
        key = _hmac(key, value + b"\x01" + additional)
        value = _hmac(key, value)
    next_state = {
        "key": key,
        "value": value,
        "counter": state["counter"] + 1,
        "reseed_counter": state["reseed_counter"],
    }
    return next_state, bytes(output[:length])


def reseed_required(state):
    """Report whether the request counter has reached the reseed interval."""
    _check_state(state)
    return state["counter"] > _RESEED_INTERVAL


def encode_state(state):
    """Render the generator state as fixed width canonical text."""
    _check_state(state)
    return "drbg1 K=%s V=%s C=%08x R=%08x" % (
        state["key"].hex().upper(),
        state["value"].hex().upper(),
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
    if type(reseed_counter) is not int or not (1 <= reseed_counter < 2 ** 64):
        raise ValueError("invalid state")
    return state