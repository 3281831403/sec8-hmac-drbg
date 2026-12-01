"""Public contract tests for the HMAC-DRBG generator."""

from __future__ import annotations

import pytest

from hmacdrbg import (
    decode_state,
    encode_state,
    generate,
    instantiate,
    reseed,
    reseed_required,
)

ENTROPY = bytes(range(32))
NONCE = bytes(range(32, 40))
PERSONAL = b"gsb-personalization"
ENTROPY2 = bytes(range(40, 72))
NONCE2 = bytes(range(72, 80))
STATE0 = (
    "drbg1 K=f9faa68e0d751ead0a8689086a5233274d9ceaa84ce6f8e9d9513da5d803cd9a "
    "V=e06cbd946170e5da9747c16e509c07807632c3708037bd6f3d28a490de0a5ff4 "
    "C=00000000 R=00000001"
)
OUT1 = bytes.fromhex("0f35fff8c5f35be1565213f197c1762fcfe45f74aa833536a6bb6e5692081f10")
STATE1 = (
    "drbg1 K=511eba59c1e3f055eaad153b1c5ac494750912289560ee66710d90741b10079e "
    "V=81d17293aba5868ca18feafd755dfaf73a07f65d482bdad658dae6767ec342ac "
    "C=00000001 R=00000001"
)
OUT2 = bytes.fromhex("8de5bc90eb9704ff65c817a3cfe1ad2ad9a2796bf24dc13e294cac087b496a8d")
STATE2 = (
    "drbg1 K=0e23d7be70456ac3b943eb955e540d49db50a0a099f9e5f1466f685b6e43295a "
    "V=fbaf3cbee9d386740906d5cec3d4a6f84a9ab811430d4e0f227922ce07bd504a "
    "C=00000002 R=00000001"
)
STATE4 = (
    "drbg1 K=a7eac0ce6293c6b9a74508fa0a327b3383026a11a764ad2f43fce6997f24ca14 "
    "V=df5e12da74365806ab477f67169c653abe0096372817209ed2ecfccca30afa39 "
    "C=00000000 R=00000002"
)
OUT5 = bytes.fromhex("6fd010725c2e310e4deb91e5c8560dd784a1f13456ae8b807df025c2706c85ec")


def test_public_instantiate_and_state_text() -> None:
    state = instantiate(ENTROPY, NONCE, PERSONAL)
    assert encode_state(state) == STATE0
    assert decode_state(STATE0) == state
    assert decode_state(encode_state(state)) == state
    with pytest.raises(ValueError):
        instantiate(b"short", NONCE)
    with pytest.raises(ValueError):
        instantiate(ENTROPY, b"short")


def test_public_first_request_is_stable() -> None:
    state = instantiate(ENTROPY, NONCE, PERSONAL)
    advanced, data = generate(state, 32)
    assert data == OUT1
    assert encode_state(advanced) == STATE1
    again, data2 = generate(state, 32)
    assert (again, data2) == (advanced, data)


def test_public_additional_input_changes_the_output() -> None:
    state = instantiate(ENTROPY, NONCE, PERSONAL)
    state, _ = generate(state, 32)
    advanced, data = generate(state, 32, b"additional-1")
    assert data == OUT2
    assert encode_state(advanced) == STATE2
    assert data != OUT1


def test_public_reseed_resets_the_request_counter() -> None:
    state = instantiate(ENTROPY, NONCE, PERSONAL)
    for _ in range(3):
        state, _ = generate(state, 32)
    reseeded = reseed(state, ENTROPY2, b"reseed-extra")
    assert encode_state(reseeded) == STATE4
    assert reseed_required(reseeded) is False
    advanced, data = generate(reseeded, 32)
    assert data == OUT5
    assert advanced["reseed_counter"] == 2


def test_public_reseed_interval_is_enforced() -> None:
    state = instantiate(ENTROPY, NONCE, PERSONAL)
    for _ in range(16):
        state, _ = generate(state, 1)
    assert reseed_required(state) is True
    with pytest.raises(ValueError):
        generate(state, 1)
    assert reseed_required(state) is True
    revived = reseed(state, ENTROPY2)
    assert reseed_required(revived) is False
    generate(revived, 1)