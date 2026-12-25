#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
"""Generate spec/vectors/phreatic-key-schedule-v1.json — spec/phreatic-v1.md §7.

This is a second implementation of the PHREATIC handshake, written from the
spec rather than from `karst-noise`, so that the vectors check the Rust code
against the document instead of against itself. Every value is computed here:

* ML-KEM-1024 (FIPS 203) comes from `kyber-py`: keys from the 64-byte seed
  `d ‖ z` (FIPS 203 §7.1 `ML-KEM.KeyGen_internal`), encapsulation from the
  32-byte message `m` (`ML-KEM.Encaps_internal`).
* SHA-384, SHA-512 and HKDF-SHA-384 come from the standard library.
* AES-256-GCM comes from `cryptography`.

`crates/karst-noise/tests/key_schedule_vectors.rs` replays the file against
the Rust code. Regenerate only when the spec's key schedule changes on
purpose; a diff in the output is otherwise a break in interoperability.

    python3 -m pip install kyber-py cryptography
    python3 scripts/gen-phreatic-key-schedule-vectors.py > spec/vectors/phreatic-key-schedule-v1.json
"""

import hashlib
import hmac
import json
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from kyber_py.ml_kem import ML_KEM_1024

PROTOCOL_LABEL = b"Karst PHREATIC v1"
SUITE_ID = 0x0002
KEY_LEN = 32


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def hkdf(ck: bytes, ikm: bytes, n: int) -> list[bytes]:
    """§2: HKDF-SHA-384, Extract with salt `ck`, Expand to `n` 32-byte outputs.

    The spec names no `info`; the empty string is what RFC 5869 defaults to.
    """
    prk = hmac.new(ck, ikm, hashlib.sha384).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < n * KEY_LEN:
        block = hmac.new(prk, block + bytes([counter]), hashlib.sha384).digest()
        okm += block
        counter += 1
    return [okm[i * KEY_LEN : (i + 1) * KEY_LEN] for i in range(n)]


def aead(k: bytes, ad: bytes, pt: bytes) -> bytes:
    """`AEAD(k, 0, ad, pt)` — AES-256-GCM under the all-zero 96-bit nonce."""
    return AESGCM(k).encrypt(bytes(12), pt, ad)


def peer_id_hint(kem_pk: bytes) -> bytes:
    """§4: `SHA-512("Karst peer-id v1" ‖ S_pk)[0..32]`."""
    return hashlib.sha512(b"Karst peer-id v1" + kem_pk).digest()[:32]


def le32(n: int) -> bytes:
    return struct.pack("<I", n)


def le16(n: int) -> bytes:
    return struct.pack("<H", n)


class Schedule:
    """§7's symmetric state, recording each step as it goes."""

    def __init__(self):
        self.h = sha384(PROTOCOL_LABEL)
        self.ck = self.h[:KEY_LEN]
        self.k = None
        self.steps = [
            {"step": "1", "op": "init", "h": self.h.hex(), "ck": self.ck.hex()}
        ]

    def mix_hash(self, step: str, name: str, d: bytes):
        self.h = sha384(self.h + d)
        self.steps.append({"step": step, "op": "MixHash", "input": name, "h": self.h.hex()})

    def mix_key(self, step: str, name: str, x: bytes):
        self.ck, self.k = hkdf(self.ck, x, 2)
        self.steps.append(
            {"step": step, "op": "MixKey", "input": name, "ck": self.ck.hex(), "k": self.k.hex()}
        )

    def mix_key_and_hash(self, step: str, name: str, x: bytes):
        self.ck, t, self.k = hkdf(self.ck, x, 3)
        self.h = sha384(self.h + t)
        self.steps.append(
            {
                "step": step,
                "op": "MixKeyAndHash",
                "input": name,
                "ck": self.ck.hex(),
                "t": t.hex(),
                "k": self.k.hex(),
                "h": self.h.hex(),
            }
        )

    def seal(self, step: str, name: str, pt: bytes, mix: bool) -> bytes:
        ct = aead(self.k, self.h, pt)
        entry = {"step": step, "op": "AEAD", "input": name, "ciphertext": ct.hex()}
        if mix:
            self.h = sha384(self.h + ct)
            entry["h"] = self.h.hex()
        self.steps.append(entry)
        return ct


def case(name, note, i_seed, r_seed, e_seed, m_s, m_e, m_ss, timestamp, psk, epoch, i_index, r_index):
    s_i_pk, s_i_sk = ML_KEM_1024.key_derive(i_seed)
    s_r_pk, s_r_sk = ML_KEM_1024.key_derive(r_seed)
    e_pk, e_sk = ML_KEM_1024.key_derive(e_seed)
    hint = peer_id_hint(s_i_pk)

    # §7.1, the initiator's view. The responder mirrors it exactly.
    st = Schedule()
    header_prefix = bytes([0x01, 0, 0, 0]) + le32(i_index) + le16(SUITE_ID) + le32(epoch)
    st.mix_hash("2", "header_prefix", header_prefix)
    st.mix_hash("3", "HASH(S_r_pk)", sha384(s_r_pk))
    st.mix_hash("4", "e_kem_pk", e_pk)
    ss_s, ct_s = ML_KEM_1024._encaps_internal(s_r_pk, m_s)
    assert ML_KEM_1024.decaps(s_r_sk, ct_s) == ss_s
    st.mix_key("5", "ss_s", ss_s)
    st.mix_hash("5", "ct_s", ct_s)
    enc_ident = st.seal("6", "peer_id_hint ‖ timestamp", hint + timestamp, mix=True)
    handshake_init = header_prefix + e_pk + ct_s + enc_ident

    ss_e, ct_e = ML_KEM_1024._encaps_internal(e_pk, m_e)
    assert ML_KEM_1024.decaps(e_sk, ct_e) == ss_e
    st.mix_key("7", "ss_e", ss_e)
    st.mix_hash("7", "ct_e", ct_e)
    ss_ss, ct_ss = ML_KEM_1024._encaps_internal(s_i_pk, m_ss)
    assert ML_KEM_1024.decaps(s_i_sk, ct_ss) == ss_ss
    st.mix_key("8", "ss_ss", ss_ss)
    st.mix_hash("8", "ct_ss", ct_ss)
    st.mix_key_and_hash("9", "psk", psk)
    # §6.2: receiver_index echoes the HandshakeInit's sender_index.
    response_header = bytes([0x02, 0, 0, 0]) + le32(r_index) + le32(i_index)
    st.mix_hash("9a", "response_header", response_header)
    enc_empty = st.seal("10", "empty", b"", mix=False)
    handshake_response = response_header + ct_e + ct_ss + enc_empty
    t_i2r, t_r2i = hkdf(st.ck, b"", 2)
    st.steps.append(
        {
            "step": "10",
            "op": "Split",
            "input": "empty",
            "initiator_to_responder": t_i2r.hex(),
            "responder_to_initiator": t_r2i.hex(),
        }
    )

    assert len(handshake_init) == 3210, len(handshake_init)
    assert len(handshake_response) == 3164, len(handshake_response)

    return {
        "name": name,
        "note": note,
        "inputs": {
            "initiator_static_kem_seed": i_seed.hex(),
            "responder_static_kem_seed": r_seed.hex(),
            "e_kem_seed": e_seed.hex(),
            "encap_rand_ct_s": m_s.hex(),
            "encap_rand_ct_e": m_e.hex(),
            "encap_rand_ct_ss": m_ss.hex(),
            "timestamp": timestamp.hex(),
            "psk": psk.hex(),
            "psk_epoch": epoch,
            "initiator_sender_index": i_index,
            "responder_sender_index": r_index,
        },
        "derived": {
            "initiator_static_kem_pk": s_i_pk.hex(),
            "responder_static_kem_pk": s_r_pk.hex(),
            "initiator_peer_id_hint": hint.hex(),
            "e_kem_pk": e_pk.hex(),
            "ss_s": ss_s.hex(),
            "ct_s": ct_s.hex(),
            "ss_e": ss_e.hex(),
            "ct_e": ct_e.hex(),
            "ss_ss": ss_ss.hex(),
            "ct_ss": ct_ss.hex(),
        },
        "steps": st.steps,
        "handshake_init": handshake_init.hex(),
        "handshake_response": handshake_response.hex(),
        "transport_keys": {
            "initiator_to_responder": t_i2r.hex(),
            "responder_to_initiator": t_r2i.hex(),
        },
    }


def main():
    common = dict(
        i_seed=bytes([0xA1]) * 64,
        r_seed=bytes([0xB1]) * 64,
        e_seed=bytes([0xE1]) * 64,
        m_s=bytes([0xE3]) * 32,
        m_e=bytes([0xF2]) * 32,
        m_ss=bytes([0xF3]) * 32,
        # §6.1: an initiator MUST send the timestamp as zeros.
        timestamp=bytes(12),
        # Distinct, non-palindromic values so a byte-order slip shows.
        epoch=0x00010207,
        i_index=0x04030201,
        r_index=0x0D0C0B0A,
    )
    out = {
        "spec": "spec/phreatic-v1.md §6.1, §6.2, §7, §7.1, §7.3",
        "note": (
            "Generated by scripts/gen-phreatic-key-schedule-vectors.py, an implementation "
            "of the spec independent of karst-noise. Steps follow §7.1 from the initiator's "
            "side; the responder reaches the same values. `h` is the 48-byte transcript "
            "after the step, `ck` and `k` the 32-byte chaining and message keys after it. "
            "Checked by crates/karst-noise/tests/key_schedule_vectors.rs."
        ),
        "suite_id": SUITE_ID,
        "protocol_label": PROTOCOL_LABEL.decode(),
        "cases": [
            case(
                "per-pair-psk",
                "A real per-pair PSK.",
                psk=bytes([0x42]) * 32,
                **common,
            ),
            case(
                "lattice-only-zero-psk",
                "§7.3 fallback: no PSK held, so 32 zero bytes. Every input but the PSK matches "
                "the first case, so the two agree through step 8 and diverge from step 9.",
                psk=bytes(32),
                **common,
            ),
        ],
    }
    json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
