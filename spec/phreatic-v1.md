<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# PHREATIC v1 — Protocol Specification

- **Status:** Draft 0.2 — Phase 1 deliverable, modeled but not externally reviewed
- **Date:** 2026-08-09
- **License:** CC-BY-4.0 with an irrevocable, royalty-free grant to implement
  in software under any license. Independent implementations are wanted.

> **Pre-release specification.** PHREATIC uses the sole CNSA 2.0 suite
> defined by [ADR-0018](../docs/adr/0018-cnsa-2-0-as-the-sole-suite.md).
> Symbolic models check the key schedule, not implementation behavior or
> side channels. External cryptographic review remains outstanding. See
> [the model results](models/README.md) and §13.3 for proof limits.

---

## 1. Introduction

PHREATIC is the handshake and transport protocol of Karst, a post-quantum mesh
VPN. It establishes mutually authenticated, forward-secret, post-quantum-secure
sessions between peers that have already been distributed each other's public
keys by a coordination server.

Its design goal is the one WireGuard has, under a constraint WireGuard does not
face: **1-RTT to first data packet, with a responder that allocates no state
until it has authenticated something** — while carrying key material roughly
twenty times larger.

### 1.1 Relationship to prior work

PHREATIC is a KEM-based Noise `IK`-shaped pattern, following **PQNoise** (Angel,
Dowling, Hülsing, Rösler, Schwabe, CCS 2022) for the KEM adaptation. It owes
**PQ-WireGuard** (Hülsing et al., IEEE S&P 2021) its security-proof structure
and **Rosenpass** its approach to stateless responders under load. It is **not**
interoperable with WireGuard.

### 1.2 What this protocol does not do

- It does not hide traffic metadata beyond fixed-size padding buckets.
- It does not resist an adversary holding a CRQC *at the time of the handshake*
  (see `docs/THREAT-MODEL.md` §3, T9).
- It does not authorize peers. Authorization is the coordination server's job;
  PHREATIC only proves a peer holds the keys the netmap attributes to it.

---

## 2. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY and
OPTIONAL are to be interpreted as in RFC 2119 / RFC 8174.

| Notation | Meaning |
|---|---|
| `a ‖ b` | Concatenation |
| `LE16/LE32/LE64(n)` | Unsigned little-endian integer |
| `HASH(x)` | SHA-384 |
| `HKDF(ck, ikm, n)` | HKDF-SHA-384; Extract with salt `ck`, Expand to `n` 32-byte outputs |
| `AEAD(k, n, ad, pt)` | AES-256-GCM; `n` a 96-bit nonce, `ad` associated data |
| `KEM.Encaps(pk) → (ct, ss)` | ML-KEM encapsulation |
| `KEM.Decaps(sk, ct) → ss` | ML-KEM decapsulation |

All multi-byte integers on the wire are little-endian. Reserved fields MUST be
transmitted as zero and MUST be ignored on receipt — **not** rejected, which
preserves forward compatibility for suite additions.

---

## 3. Cryptographic suites

PHREATIC has one fixed suite, per
[ADR-0018](../docs/adr/0018-cnsa-2-0-as-the-sole-suite.md). Implementations
MUST accept only identifier `0x0002`, and MUST reject every other identifier
before processing the handshake body. There is no suite negotiation or fallback.

| ID | Name | KEM | Signature | AEAD | Hash | Category |
|---|---|---|---|---|---|---|
| `0x0002` | `KARST_2` | ML-KEM-1024 | ML-DSA-87 | AES-256-GCM | SHA-384 | 5 |

The identifier is bound into the transcript before any secret is derived.
Implementations MUST run every algorithm in this row.

### 3.1 The registry was renumbered on 2026-08-25 — **amends this draft**

An earlier draft of this document defined three suites, with `KARST_1` running
ChaCha20-Poly1305. [ADR-0015](../docs/adr/0015-cnsa-2-0-as-a-mandate.md) item 7
removed it and reassigned the two survivors:

| Wire | Before | After |
|---|---|---|
| `0x0001` | `KARST_1` — ChaCha20-Poly1305 | `KARST_1` — AES-256-GCM (was `0x0002`) |
| `0x0002` | `KARST_2` — AES-256-GCM | `KARST_2` — the CNSA 2.0 profile (was `0x0003`) |
| `0x0003` | `KARST_3` — CNSA 2.0 | *unallocated* |

**ChaCha20-Poly1305 was removed for conformance, not for weakness.** It is
RFC 8439, an IETF specification, and is not a NIST algorithm: it cannot run
inside a FIPS 140-3 boundary and CNSA 2.0 does not name it. Once CNSA 2.0 became
a mandate rather than an option, a suite no mandated deployment could select was
a second code path and a second set of test vectors for nobody. The cost is
real and was accepted: a node without AES-NI or ARMv8 crypto extensions pays for
AES-256-GCM in software.

**Reusing `0x0001` and `0x0002` for different suites is something a deployed
registry must never do.** It was done here exactly once, while there was no
deployed base and therefore nothing to be incompatible with. Any document,
capture or test vector predating 2026-08-25 must be read against the "Before"
column. `0x0003` is left unallocated rather than recycled a second time.

> **Amendment, 2026-09-05.** ADR-0018 retires `0x0001` and all application
> DH keys, and removes suite selection. `0x0002` keeps its numeric value and
> is the only accepted suite. The renumbering table above is historical.

`0x0000` and `0xFFFF` remain reserved. No retired identifier is reused.
All current message sizes below describe `0x0002`.

---

## 4. Node identity

A Karst node holds **two** long-term keypairs:

| Key | Algorithm | Size (pk) | Purpose |
|---|---|---|---|
| Identity `I` | ML-DSA-87 | 2592 B | Signed by the Bedrock chain; establishes the node is authorized to exist |
| Static KEM `S` | ML-KEM-1024 | 1568 B | Post-quantum authentication in the handshake |

`I` is **not used by PHREATIC**. It serves Bedrock chain verification
(PLAN.md §4.5) and is listed for completeness. `S` is the only static
session-key input. There is no static or ephemeral DH key.

The **peer identity hint** is

```
peer_id_hint = SHA-512("Karst peer-id v1" ‖ S_pk)[0..32]
```

32 bytes, unsalted and session-independent, per
[ADR-0005](../docs/adr/0005-identity-model-and-peer-presentation.md).

**SHA-512 here is fixed, independently of the SHA-384 transcript.** The
hint is a precomputed roster lookup label. The static key is separately bound
into the session at step 3 of §7.1, `MixHash(HASH(S_r_pk))`, using SHA-384.
The fragment MAC key of §9.2 also uses SHA-512 independently of the transcript.
`S_pk` is exactly 1568 bytes; replacing it changes the node's hint and requires
updating the peer's netmap entry.

> **Normative note — do not session-bind the hint.** Deriving it as
> `MAC(ss, S_pk)` or any session-dependent function gains nothing (an attacker
> who can decrypt already holds `ss`) and converts the responder's O(1)
> precomputed lookup into **O(N) work per handshake after the cookie check** — a
> denial-of-service amplifier scaling with aquifer size. Implementations MUST
> derive the hint as specified.

A node MUST know, for every peer it may communicate with, that peer's
`peer_id_hint`, `S_pk` and current per-pair PSK. These are distributed
in the netmap.

---

## 5. Datagram format

Every PHREATIC datagram is a single UDP payload subject to §10.

```mermaid
packet-beta
    title PHREATIC fragment header
    0-31: "reassembly_id (4 B)"
    32-33: "idx"
    34-35: "cnt"
    36-39: "rsv"
    40-63: "reserved (3 B)"
    64-191: "frag_mac (16 B)"
```

The variable-length fragment payload follows the header at bit 192.

- `reassembly_id` — sender-chosen, MUST be drawn from a CSPRNG.
- `idx` — 2 bits, 0-based fragment index.
- `cnt` — 2 bits, total fragment count minus one; maximum 4 fragments.
- `frag_mac` — 16 bytes, §9.2. **Authentication is per-fragment, not
  per-message**, so an invalid fragment is discarded before it can enter a
  reassembly buffer.

Header is 24 bytes. Against a 1280-byte IPv6 minimum MTU, 40 bytes of IPv6
header and 8 of UDP, maximum fragment payload is **1208 bytes**.

**The datagram budget is two-tier** (§13.6). A datagram whose header declares
`count > 1` MUST NOT exceed `HANDSHAKE_DATAGRAM_MAX` (1232 B of UDP payload);
receivers MUST reject one that does. A datagram with `count == 1` — a complete,
unfragmented message — MAY reach `TRANSPORT_DATAGRAM_MAX` (1336 B), which is
what lets a full-size tunnel packet travel without fragmenting. Because the
larger bound is available only to complete messages, nothing over 1208 bytes can
enter a reassembly buffer and §9.1's memory analysis is unaffected.

Implementations MUST NOT rely on IP-layer fragmentation and SHOULD set the IPv4
DF bit.

---

## 6. Handshake messages

### 6.1 HandshakeInit (`type = 0x01`) — 3210 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `type = 0x01` |
| 1 | 3 | reserved |
| 4 | 4 | `sender_index` |
| 8 | 2 | `suite_id = 0x0002` |
| 10 | 4 | `psk_epoch` |
| 14 | 1568 | `e_kem_pk` — initiator ephemeral ML-KEM-1024 public key |
| 1582 | 1568 | `ct_s` — `KEM.Encaps(S_r)` ciphertext |
| 3150 | 60 | `enc_ident` — AEAD over `peer_id_hint ‖ timestamp` (44 B plaintext + 16 B tag) |
| **3210** | | **total** |

`timestamp` is 12 bytes and carries **no replay protection** (§13.17). An
initiator MUST send it as all zeros. A responder MUST ignore its value: it
MUST NOT reject, order or rate-limit a `HandshakeInit` by it. The field is
kept so that the wire format does not change. A responder MUST check
`suite_id` against `0x0002` before processing the body. No DH field is present.

### 6.2 HandshakeResponse (`type = 0x02`) — 3164 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `type = 0x02` |
| 1 | 3 | reserved |
| 4 | 4 | `sender_index` |
| 8 | 4 | `receiver_index` |
| 12 | 1568 | `ct_e` — `KEM.Encaps(e_kem_pk)` ciphertext |
| 1580 | 1568 | `ct_ss` — `KEM.Encaps(S_i)` ciphertext |
| 3148 | 16 | `enc_empty` — AEAD tag over empty plaintext, confirming key agreement |
| **3164** | | **total** |

`sender_index` is the responder's local index for this peer. `receiver_index`
echoes the `HandshakeInit`'s `sender_index`. Both are bound into the
transcript with the rest of the 12-byte header (§13.4), so an initiator
completes whatever they hold; responders before §13.16 wrote zero in
`receiver_index`.

### 6.3 CookieReply (`type = 0x03`) — 64 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `type = 0x03` |
| 1 | 3 | reserved |
| 4 | 4 | `receiver_index` |
| 8 | 16 | `nonce` |
| 24 | 40 | `enc_cookie` — 24 B cookie + 16 B tag |

### 6.4 Size invariants — normative

Implementations MUST enforce, and test suites MUST assert:

1. **Anti-amplification:** `|HandshakeInit| > |HandshakeResponse|` — 3210 > 3164,
   a margin of **46 bytes**. A responder MUST NOT emit more bytes to an
   address-unvalidated source than it has received from it.
2. **Fragment budget:** `|HandshakeInit| ≤ 3 × 1208 = 3624`. Current headroom
   is **414 bytes**. A field exceeding that budget requires a fourth fragment
   and a new analysis of loss and denial-of-service behavior.

Both invariants are compile-time assertions in `karst-proto`.

### 6.5 Suite `0x0002` needs three fragments

Both handshake messages require three fragments, within the four-fragment
cap. All three fragments of each message must arrive. At independent 5%
per-datagram loss, per-message success is approximately `0.95³ = 86%` before
retries. This is an availability cost of the fixed parameter sizes.

The 24-byte fragment header, 1208-byte payload bound, MAC, and reassembler
are those defined in §5 and §9. `karst-crypto` derives message sizes from the
fixed parameters and tests their fragment counts.

---

## 7. Key schedule

Noise-style, over the suite hash.

```
PROTOCOL_LABEL = "Karst PHREATIC v1"

MixHash(d):         h  ← HASH(h ‖ d)
MixKey(x):          ck, k    ← HKDF(ck, x, 2)
MixKeyAndHash(x):   ck, t, k ← HKDF(ck, x, 3);  MixHash(t)
```

### 7.1 Initiator

```
 1.  h ← HASH(PROTOCOL_LABEL); ck ← h[0..32]
 2.  MixHash(header_prefix)                 // all 14 header bytes — §13.4
 3.  MixHash(HASH(S_r_pk))                   // responder static, from netmap
 4.  MixHash(e_kem_pk)
 5.  (ct_s, ss_s) ← KEM.Encaps(S_r_pk)
     MixKey(ss_s); MixHash(ct_s)             // authentication of responder
 6.  enc_ident ← AEAD(k, 0, h, peer_id_hint ‖ timestamp)
     MixHash(enc_ident)
     ── send HandshakeInit ──
 7.  ss_e ← KEM.Decaps(e_kem_sk, ct_e); MixKey(ss_e); MixHash(ct_e)
 8.  ss_ss ← KEM.Decaps(S_i_sk, ct_ss); MixKey(ss_ss); MixHash(ct_ss)
 9.  MixKeyAndHash(psk[psk_epoch])           // PSK mixed LAST — gates the key
 9a. MixHash(response_header)               // all 12 header bytes — §13.4
10.  verify enc_empty; T_send, T_recv ← HKDF(ck, ε, 2)
```

The responder performs the mirrored operations. `HASH` is SHA-384 and the
transcript is 48 bytes wide. Chaining and message keys are 32 bytes. No DH
operation or placeholder contribution is mixed into this schedule.

### 7.2 Why the ordering matters

- The PSK is mixed **last**, after every KEM contribution, so it gates
  the final session key rather than seasoning an early chaining value
  ([ADR-0004](../docs/adr/0004-handshake-mtu-and-kem-selection.md) §3).
- The **entire header prefix** is bound at step 2, before any secret material,
  so a downgrade attempt — or tampering with any header field — invalidates the
  transcript ([ADR-0006](../docs/adr/0006-cryptographic-agility-layer.md),
  §13.4).
- Three KEM encapsulations provide the three properties: `ss_s` authenticates
  the responder, `ss_e` provides forward secrecy, and `ss_ss` authenticates
  the initiator. The PSK gates the final key. There is no classical
  assumption-diversity hedge; see ADR-0018 for the accepted tradeoff.

### 7.3 PSK selection and fallback

`psk_epoch` selects the per-pair PSK. Responders MUST accept epoch *n* and
*n−1* and MUST reject any other. Epochs rotate every 86400 s and on any Bedrock
event.

If a node holds no PSK for a peer it MUST use 32 zero bytes and MUST mark the
session **lattice-only**. Such sessions MUST be reported to the coordination
server for the crypto posture view (PLAN.md §8.1) and SHOULD be surfaced
locally. Implementations MUST NOT silently treat a zero PSK as equivalent to a
real one.

> A downgrade-to-zero-PSK attack is the most obvious avenue against this design.
> The Verifpal and ProVerif models MUST model the fallback explicitly.

---

## 8. Transport phase

```mermaid
packet-beta
    title PHREATIC transport header
    0-7: "type = 0x04 (1 B)"
    8-31: "reserved (3 B)"
    32-63: "receiver_index (4 B)"
    64-127: "counter (8 B)"
```

The variable-length AEAD ciphertext and its 16-byte tag follow the header at
bit 128.

- `receiver_index` is the index the **receiver** announced as `sender_index`
  in its handshake message for this session — its `HandshakeInit` if it
  initiated, its `HandshakeResponse` if it responded — never the sender's own
  index. A receiver MAY use it to attribute a message whose source address it
  has not recorded (the AEAD still decides); that only works if it names the
  receiver's slot (§13.16).
- `counter` is a 64-bit little-endian nonce counter, never reused under a key.
- AEAD nonce is `LE32(0) ‖ LE64(counter)`.
- The full 16-byte header (`type ‖ reserved ‖ receiver_index ‖ counter`) is
  the AEAD's associated data. It travels in cleartext, but every byte of it
  MUST be authenticated — not merely `counter`, which is covered only
  incidentally by feeding the nonce (§13.13).
- Replay rejection uses a sliding window of at least 2048 entries.
- Transport messages are **never fragmented**. A sender MUST refuse a packet
  whose sealed length would exceed `TRANSPORT_PAYLOAD_MAX` (1312 B) rather than
  split it; that is the interface MTU's job to prevent. Note this requires the
  larger datagram budget of §5 — a full-size tunnel packet does *not* fit the
  minimum-MTU bound, which is why the two tiers exist (§13.6).
- Plaintext MUST be padded to a multiple of 16 bytes. **The transport layer
  carries no length field**: the receiver recovers the unpadded length from the
  inner IP header, as WireGuard does. An implementation carrying payloads that
  are not self-describing MUST add its own framing — treating trailing padding
  as data is a parsing bug waiting to happen.
- **Authenticate before touching the replay window.** A receiver MUST verify
  the AEAD tag *before* recording the counter as seen. Recording first lets an
  attacker who can forge counter values burn window slots and lock out the
  legitimate peer — a denial-of-service with no cryptographic break required.

### 8.1 Rekeying and simultaneous open — normative state machine

§14 item 9. Constants (`REKEY_AFTER_TIME`, `REKEY_AFTER_MESSAGES`,
`REJECT_AFTER_TIME`, `HANDSHAKE_GIVE_UP`) are in §10; this gives the
transitions between them.

**States.** A peer relationship is in exactly one of:

- **Idle** — no session, nothing in flight.
- **Handshaking** — a `HandshakeInit` sent, awaiting `HandshakeResponse`.
- **Established** — a live session exists. Established carries two
  independent flags:
  - **Role**: *initiator*, if this end's own dial produced the live session,
    or *responder*, if it was produced by answering the peer's.
  - **Rekey**: *quiescent*, or *rekeying* — a second handshake is in flight
    alongside the live session, which stays fully usable throughout (§2.4
    rekeys this way specifically so traffic never stalls for a round trip).

**Rule: only the initiator rekeys.** A responder MUST NOT dial a fresh
handshake on `REKEY_AFTER_TIME`/`REKEY_AFTER_MESSAGES` — it waits for the
peer's. Both ends independently rekeying the same live session is the
*simultaneous rekey* case below, not a required behavior; asymmetric rekeying
is what keeps ordinary operation to one handshake per interval instead of two.

**Rule: a responder session is not trusted until confirmed.** Deriving
`HandshakeResponse` keys does not, by itself, replace a live session or get
reported as established (§12.6) — a `HandshakeInit` is forgeable by anyone
holding the recipient's public keys (§12.5). The derived keys wait, unused for
sending, until the first message that authenticates under them arrives, which
is the peer's own proof of completion; only then do they become the session.

**Rule: simultaneous open converges by a tie-break, not by discarding.** A
pair that each knows the other's endpoint performs a *simultaneous open* on
every connection, not as an edge case: each dials, each then receives and
answers the other's `HandshakeInit` before its own completes, and each ends
up with two independent, cryptographically unrelated handshake completions
for the same pair — the one it dialed, and the one it answered. Discarding
the outstanding dial when the inbound one is answered was tried and is wrong:
it stalls the initiator's completion, which the peer is still waiting to
receive, and produces two ends that both report established while unable to
decrypt each other (GitHub issue [#39](https://github.com/karst-net/karst/issues/39)).

Keeping both is necessary, but leaves the pair with two coexisting,
independently-derived key sets unless something converges them onto one —
otherwise each end seals with its own initiator-role keys and reads the
peer's only through the responder-role ones, a second AEAD attempt on every
inbound datagram for the life of the session. Implementations MUST converge
using this tie-break, which needs no additional round trip because both ends
already hold both values:

> Compare the two ends' static KEM public keys (`S_pk`, §4) as byte strings.
> The higher one's *initiator* role is the handshake the pair keeps. The
> other end's own outstanding or newly-completed handshake in that role MUST
> be discarded rather than installed.

The tie-break compares the static KEM public keys directly. Comparing values both ends
already parsed out of the netmap and their own key file needs one fewer
derivation and is exactly as valid for breaking a tie.

**The losing side does not always learn it lost immediately, and MUST NOT be
made to.** Whichever side's own handshake happens to complete *first*,
before it has any way to know a collision exists, legitimately becomes the
live session at that moment — there is nothing to compare against yet. If
that side turns out to be the tie-break's loser once the peer's competing
completion is also known, applying the rule immediately, on the strength of
the bare, unauthenticated second `HandshakeInit` that reveals the collision,
would violate the previous rule: an implementation MUST NOT let an
unconfirmed handshake message override a session already in use. The loser
corrects itself the same way any responder session is trusted — on the first
authenticated transport message from the peer, which is also the message
that proves the peer converged on the winning pairing. Until then the pair
is fully usable in both directions (via the responder-confirmation slot each
side already holds for exactly this purpose); what is delayed is only the
bookkeeping, for at most one message in the losing direction.

**A loser keeps its own completed handshake until the kept session proves
itself.** Losing the tie-break keeps the responder-role session derived from
the winner's `HandshakeInit`, on the assumption that the winner completes
that handshake with *this* end's response. That assumption can be false: the
winner may already have completed the same `HandshakeInit` with another
process holding this end's static key — its previous incarnation, before a
restart — or the `HandshakeInit` may be a replay (§12.5). The loser's own
completed handshake, by contrast, is one the peer provably holds: its
`HandshakeResponse` authenticated. A loser whose live session has not yet
authenticated any inbound transport message MUST therefore retain its own
newly-derived keys rather than discard them, and:

- drop them as soon as a transport message authenticates under the live
  session — the tie-break's assumption held;
- otherwise, once `YIELD_PROOF` has elapsed, adopt them as the live session
  (this end becomes the initiator), keep the previous live session
  decryption-only until it expires, and send a keepalive.

GitHub issue [#516](https://github.com/karst-net/karst/issues/516): without
this, a peer restarted moments after the other side would seal every packet
under keys the other side never derived — both ends established, every
datagram failing AEAD — until the other side's next rekey.

**An initiator confirms with a keepalive.** Whenever an end begins sealing
under keys from a handshake *it* initiated — a first handshake, a rekey, a
tie-break win, or the fallback above — it MUST immediately send a keepalive:
a transport message with an empty plaintext. Receivers MUST NOT deliver it.
§12.6 leaves the responder holding new keys as an unconfirmed claim until a
transport message authenticates under them; an initiator with no traffic of
its own would otherwise never send one, leaving the responder sealing under
keys the initiator may no longer hold. It is also what proves a tie-break
loser's kept session within one round trip, well inside `YIELD_PROOF`, so an
ordinary simultaneous open never reaches the fallback. While nothing has
authenticated under the new keys, the initiator MUST repeat the keepalive,
`YIELD_PROOF` apart, up to `KEEPALIVE_REPEATS` times, and only within
(`KEEPALIVE_REPEATS` + 1) × `YIELD_PROOF` of starting to seal under them: one
lost keepalive would otherwise leave an initiator with no traffic of its own
unconfirmed indefinitely. The window keeps a flow that never answers — one-way
traffic — from collecting repeats for the life of the session.

**Keys are judged by what arrived since they were installed.** Across a
restart two processes hold the same static key, and a datagram the old one
left on the wire can arrive after the new one starts. So "this session has
authenticated an inbound transport message" in the rules below means *since
it became the live session*, not ever.

**An unproven live session yields to keys the peer is using** (GitHub issue
[#666](https://github.com/karst-net/karst/issues/666)). A
`HandshakeResponse` proves only that *some* process holding the peer's static
key answered; after a restart that can be the peer's previous process,
answering a retransmitted `HandshakeInit` before it died. An end that installs
such keys — by completing its own handshake, winning the tie-break, or the
loser's fallback above — would seal for keys no live process holds, while the
keys the live peer uses sit in the decryption-only slot, where traffic under
them opens but changes nothing. So, if nothing has authenticated under the
live session for `YIELD_PROOF` since it was installed or last authenticated
anything, and a transport message has authenticated under the decryption-only
keys after that, an end MUST restore the decryption-only keys as the live
session, keeping the displaced ones decryption-only in their place. The
restored session takes back the role it was derived in; if that is
responder, any rekey of this end's own in flight is abandoned.

**A responder whose live session never proves itself dials.** From Idle, the
first `HandshakeInit` answered becomes the live session (§12.6 has no working
session to protect), and after a restart that can be a stale retransmission
of a handshake the peer already completed with this end's previous process.
Nothing will ever authenticate under such keys, and neither end would act:
the responder never rekeys, and a local dial is a no-op while established.
A responder MUST therefore dial a handshake of its own, carried as a rekey,
if nothing has authenticated under its live session within
(`KEEPALIVE_REPEATS` + 1) × `YIELD_PROOF` of installing it — by then a
genuine initiator's keepalive and every repeat of it would have arrived. The
rekey beside a responder-role live session is the simultaneous-open shape,
and the tie-break rows below resolve it.

**A responder remembers more than one answer, and more than one pending
set.** An initiator retransmits the identical `HandshakeInit` until answered
(§10), and a responder MUST answer a retransmission with the
`HandshakeResponse` it already sent rather than derive new keys — new keys
would displace the set the initiator completed under. Across a peer restart
the retransmissions of two processes interleave, so remembering only the
last answer makes every arrival look new; an implementation MUST remember at
least the last four. For the same reason a new pending set (§12.6) MUST NOT
discard the one it displaces: the displaced set may be the live peer's, the
newer a stale retransmission's. Two pending sets are kept; whichever a
transport message authenticates under first is promoted.

**Transitions:**

| State | Event | Action | Next state |
|---|---|---|---|
| Idle | Local dial | Send `HandshakeInit` | Handshaking |
| Handshaking | Retry timer | Resend `HandshakeInit` | Handshaking |
| Handshaking | `HANDSHAKE_GIVE_UP` elapsed | None | Idle |
| Handshaking | Valid `HandshakeResponse` | Derive session keys; send a keepalive | Established, initiator, quiescent |
| Handshaking | Inbound `HandshakeInit` from this peer (simultaneous open) | Answer it; derive responder-role keys and install as the live session; carry the outstanding dial into the rekey slot | Established, responder, rekeying |
| Established, initiator, quiescent | `REKEY_AFTER_TIME`/`REKEY_AFTER_MESSAGES` | Dial a fresh handshake alongside the live session | Established, initiator, rekeying |
| Established, responder, quiescent | `REKEY_AFTER_TIME`/`REKEY_AFTER_MESSAGES` | None — only the initiator rekeys | unchanged |
| Established, *, rekeying | Rekey retry timer | Resend the rekey's `HandshakeInit` | unchanged |
| Established, *, rekeying | Rekey's `HANDSHAKE_GIVE_UP` elapsed | Abandon the rekey attempt; live session unaffected | Established, *, quiescent |
| Established, initiator, rekeying | Valid `HandshakeResponse` for the rekey | New session replaces the live one; the old one is kept, decryption-only, until it expires; send a keepalive | Established, initiator, quiescent |
| Established, responder, rekeying | Valid `HandshakeResponse` for the carried-over dial, **and this end wins the tie-break** | Same as the row above | Established, initiator, quiescent |
| Established, responder, rekeying | Valid `HandshakeResponse` for the carried-over dial, **and this end loses the tie-break** | The live (responder-role) session is unaffected. If it has already authenticated an inbound transport message, discard the newly-derived keys; otherwise retain them as *yielded* | Established, responder, quiescent (with a yielded set if retained) |
| Established, responder, yielded set | Transport message authenticates under the live session | Discard the yielded keys | Established, responder, quiescent |
| Established, responder, yielded set | `YIELD_PROOF` elapsed with nothing authenticated under the live session | Yielded keys replace the live session; the old one is kept, decryption-only, until it expires; send a keepalive | Established, initiator, quiescent |
| Established, any | Inbound `HandshakeInit` from this peer, live session already in use | Answer it; hold the derived keys unused, pending confirmation (§12.6) | unchanged, with a pending set |
| Established, any, pending set | First transport message that authenticates under the pending keys | Promote them to the live session; the old live session is kept, decryption-only, until it expires; any rekey of this end's own in flight is abandoned — the peer's own handshake settled the pair instead | Established, responder, quiescent |
| Established, any, pending set | Inbound `HandshakeInit` from this peer, not a retransmission of one already answered | Answer it; the new keys become the pending set, the displaced set is kept as a second pending set | unchanged, with two pending sets |
| Established, initiator, new keys unconfirmed | `YIELD_PROOF` elapsed since the last keepalive, fewer than `KEEPALIVE_REPEATS` sent, within (`KEEPALIVE_REPEATS` + 1) × `YIELD_PROOF` of installing the keys | Send a keepalive | unchanged |
| Established, any, live session unconfirmed | Nothing authenticated under the live session for `YIELD_PROOF`, and a transport message authenticated under the decryption-only keys after that | Swap: the decryption-only keys become the live session in the role they were derived in; the displaced live session becomes decryption-only | Established, (restored role), quiescent |
| Established, responder, quiescent, live session unconfirmed | (`KEEPALIVE_REPEATS` + 1) × `YIELD_PROOF` since installing it with nothing authenticated | Dial a fresh handshake in the rekey slot | Established, responder, rekeying |
| Established, any | `REJECT_AFTER_TIME` elapsed | Session closed, regardless of any rekey in flight | Idle |
| Established, any | Inbound transport message under the live, previous, or pending keys | Deliver, unless the plaintext is empty (a keepalive) | unchanged (except the pending-set and yielded-set rows above) |

---

## 9. Denial-of-service mitigation

This section is where PHREATIC differs most from WireGuard and is the
highest-risk part of the protocol (`docs/THREAT-MODEL.md` R1).

### 9.1 Responder state discipline

A responder MUST NOT allocate reassembly state for an address-unvalidated source
while above `LOAD_THRESHOLD` outstanding handshakes. In that condition it MUST
discard the fragment and MAY emit a CookieReply — 64 bytes against ≥1208
received, an amplification ratio below 0.06.

Below the threshold a responder MAY buffer, subject to a global cap and a
per-source-address budget, with `REASSEMBLY_TIMEOUT` eviction.

A responder MUST NOT act on a partially reassembled message under any
circumstances.

**Only the final fragment may be short.** Every fragment with
`idx + 1 < count` MUST carry exactly `FRAGMENT_PAYLOAD_MAX` bytes, and a
responder MUST reject any that does not. Without this rule an attacker can send
undersized non-final fragments, leaving gaps in the reassembly buffer that are
never written; whether those gaps are then treated as zeroes or as stale
contents is an implementation accident, and neither is acceptable. The rule
also makes each fragment's offset a pure function of its index, so no
length-tracking arithmetic is needed on the pre-authentication path.

Entries MUST be keyed by **(source, `reassembly_id`)**, never by
`reassembly_id` alone: two peers may independently choose the same identifier,
and merging their fragments would corrupt both messages.

### 9.2 Fragment MAC

```
frag_mac = HMAC(mac_key, type ‖ reassembly_id ‖ idx ‖ cnt [‖ payload])
           truncated to the leftmost 16 bytes
```

**The payload is covered for `HandshakeInit` and `HandshakeResponse` only.**
For `CookieReply` and `TransportData` the MAC input is 7 bytes regardless of
packet size, so its cost is constant — see §13.8 for why that's the right
trade-off on the transport path. For the two handshake types the input is 7
bytes plus the fragment's payload — see §13.11 for why: §13.8 originally
removed payload coverage everywhere, and the adversarial reading §14 item 10
asked for found that didn't hold for `mac2`'s address validation on the
bounded handshake path, only for the high-volume transport path the original
measurement was against.

with **HMAC-SHA-512 under every suite** — see §13.9 for why this one is not the
suite hash — and

```
mac_key = HASH("Karst mac1 v1" ‖ S_r_pk)     before cookie validation
        = HASH("Karst mac2 v1" ‖ cookie)     after
```

where **`S_r` is the static key of the message's recipient** — not of the
handshake's responder. A receiver therefore verifies every inbound fragment
with a single key derived from its own static key, whatever the sender, session
or role. See §13.7; the distinction is load-bearing for §9.1, because a key that
depended on the session could not be selected until the datagram had already
been attributed to one.

This replaces WireGuard's message-level `mac1`/`mac2`. Comparison MUST be
constant-time.

**Why HMAC with the suite hash rather than keyed BLAKE2s.** WireGuard uses
keyed BLAKE2s, chosen for speed. Performance is not the binding constraint
here: a MAC over ≤1208 bytes costs on the order of 1–2 µs, against the 20–50 µs
ML-KEM decapsulation it gates, so any modern MAC is comfortably cheap enough.
Consistency therefore wins — one hash primitive per suite, no new primitive in
the agility registry (ADR-0006), and no additional construction in the audit
surface. 128-bit truncation is ample for both uses below.

> **What the fragment MAC is, and is not.** `mac1`'s key derives from `S_r_pk`,
> which is **public**. Anyone who knows the responder's static key can compute
> valid `mac1` values over any payload they choose, covered or not — it is a
> cheap filter against scanning and untargeted flooding — exactly WireGuard's
> `mac1` — **not** an authenticator, and it provides **no reassembly
> integrity**, regardless of §13.11's payload coverage. `mac2` is keyed by the
> secret cookie and therefore does authenticate, but only that the sender can
> receive at the claimed address — and it is specifically `mac2`, on the two
> handshake types, that payload coverage protects (§13.11): without it, an
> eavesdropper who captured one valid `mac2`'d fragment — never mind the
> cookie itself — could splice its header onto a payload of its own choosing.
>
> Integrity of the reassembled message comes solely from the message-level AEAD
> tag, for `CookieReply` and `TransportData`, and *additionally* from the
> per-fragment MAC for the two handshake types. Implementations MUST NOT treat
> a valid `frag_mac` as evidence about the sender's identity or about
> fragments belonging together for `CookieReply` or `TransportData` — that
> would be a vulnerability, and it is the most likely misreading of this
> section.

### 9.3 Cookies

Cookies are stateless: `cookie = MAC(R_secret, source_ip ‖ source_port)`, with
`R_secret` rotated every `COOKIE_ROTATION` seconds. The responder holds no
per-initiator state.

---

## 10. Constants

| Name | Value | Source |
|---|---|---|
| `DATAGRAM_MAX` | 1280 B | IPv6 minimum MTU; bounds the handshake |
| `HANDSHAKE_DATAGRAM_MAX` | 1232 B | §5 — UDP payload under `DATAGRAM_MAX` |
| `FRAGMENT_PAYLOAD_MAX` | 1208 B | §5 |
| `TRANSPORT_PAYLOAD_MAX` | 1312 B | §13.6 — sealed message, unfragmented only |
| `TRANSPORT_DATAGRAM_MAX` | 1336 B | §13.6 — UDP payload, unfragmented only |
| `MAX_FRAGMENTS` | 4 | ADR-0004 |
| `TUNNEL_MTU` | 1280 B | §13.6 — floor set by RFC 8200 §5 |
| `REASSEMBLY_TIMEOUT` | 3 s | ADR-0004 |
| `HANDSHAKE_RETRY_INITIAL` | 300 ms, jittered exponential backoff | ADR-0004 |
| `HANDSHAKE_RETRY_MAX` | 5 s — **cap on the backoff** | §13.5 |
| `HANDSHAKE_GIVE_UP` | 90 s | §13.5 |
| `REKEY_AFTER_TIME` | 120 s | PLAN.md §2.4 |
| `REKEY_AFTER_MESSAGES` | 2⁶⁰ | PLAN.md §2.4 |
| `REJECT_AFTER_TIME` | 180 s | |
| `YIELD_PROOF` | 2 s | §8.1, §13.14 — tie-break loser's fallback; §13.15 |
| `KEEPALIVE_REPEATS` | 3 | §8.1, §13.15 — repeats of an unconfirmed initiator's keepalive |
| `PQ_REKEY_INTERVAL` | 600 s | PLAN.md §2.4 |
| `COOKIE_ROTATION` | 120 s | §9.3 |
| `PSK_EPOCH_DURATION` | 86400 s | ADR-0004 |
| `REPLAY_WINDOW` | ≥ 2048 | §8 |

---

## 11. Error handling

PHREATIC has **no error messages**. Every failure is a silent discard with local
logging only. In particular, a responder that cannot resolve a `peer_id_hint`
MUST discard the message silently and MUST NOT signal the miss — replying would
make every node a membership oracle for its own roster (ADR-0005).

The sole exception is CookieReply, which is a load-shedding signal rather than
an error.

---

## 12. Security considerations

1. **Identity confidentiality** degrades to *pseudonymity*, not identification:
   an adversary holding the responder's static key plus recorded traffic
   recovers `peer_id_hint`, a one-way function of a public key, not the key.
2. **The netmap is a secret.** It carries per-pair PSKs and, under §13.1, static
   KEM keys. It MUST be encrypted at rest and MUST NOT appear in logs, traces or
   diagnostic bundles.
3. **The fragment reassembler is the pre-authentication attack surface.** It
   processes attacker-controlled bytes before any authentication and is the most
   security-critical code in an implementation. Continuous fuzzing is REQUIRED;
   a memory-safe language is strongly RECOMMENDED.
4. **A compromised coordination server** cannot decrypt traffic — it holds no
   KEM private keys — but it derives the PSKs. Server compromise combined
   with a full lattice break is a total break (`docs/THREAT-MODEL.md` §5).
5. **HandshakeInit is unauthenticated by design.** `k2` derives from `ss_s` and
   `dh_es`, both computable by anyone holding the responder's *public* `S_r`
   and `D_r`. Any party can therefore fabricate a well-formed HandshakeInit.
   This is **not** true of WireGuard, whose first message mixes the
   static-static `DH(S_i, S_r)` before it encrypts its timestamp, so only a
   holder of a static private key can produce one. PHREATIC has no initiator
   contribution before `enc_ident`, which is why its timestamp cannot do the
   job WireGuard's does (§13.17). Initiator authentication completes only
   after HandshakeResponse, when the initiator must decapsulate `ct_ss`.

   The consequence is a denial-of-service requirement, not a secrecy one: a
   responder MUST NOT commit expensive state on HandshakeInit alone. This is
   what §9 exists for, and the Verifpal model confirms the cookie mechanism is
   load-bearing rather than defense in depth. Implementers who assume accepting
   a HandshakeInit means anything about peer identity will build a
   vulnerability.

6. **The responder has no assurance until the first transport message.** Having
   sent HandshakeResponse, a responder has derived session keys but has *no*
   evidence the initiator exists or completed — it has seen only a forgeable
   HandshakeInit (§12.5). Key agreement is confirmed only when a transport
   message authenticates under the derived key. ProVerif establishes this
   sharply: the agreement query is **false** if the responder claims completion
   on sending HandshakeResponse and **true** if it waits. A 1-RTT protocol
   cannot do better.

   Therefore a responder MUST NOT, on emitting HandshakeResponse:
   - tear down an existing working session with that peer;
   - record the session as established in audit or crypto-posture reporting;
   - count it against connection quotas or admission limits.

   All of these MUST wait for the first authenticated transport message.


---

## 13. Changes arising from this draft

### 13.1 Static X25519 key added to node identity — **amends ADR-0005**

> **Historical and reversed, 2026-09-05.** ADR-0018 removes the DH identity
> introduced here. The following records why it was needed for the former
> hybrid. Current identities and the key schedule are defined in §4 and §7.


[ADR-0005](../docs/adr/0005-identity-model-and-peer-presentation.md) defines node
identity as ML-DSA-87 plus a static ML-KEM-768 key. Writing §7 exposed a gap:
with no *static* X25519 key, the classical hybrid could only ever be
ephemeral–ephemeral, giving forward secrecy against a passive classical
adversary but **no classical authentication**.

Authentication would then rest entirely on ML-KEM — precisely the single point of
failure [ADR-0002](../docs/adr/0002-hybrid-key-agreement.md) claims to have
eliminated. An active adversary who broke ML-KEM would defeat authentication
*and*, through impersonation, confidentiality.

**Resolution:** node identity gains a static X25519 keypair `D` (§4). The
handshake performs three DH operations (`es`, `ee`, `se`) mirroring its three KEM
encapsulations, so each security property is protected by both families.

**Cost: zero wire bytes.** Static DH public keys come from the netmap, so message
sizes are unchanged at 2378/2236. The netmap grows 32 B per peer against roughly
3200 B already — under 1%.

ADR-0005 and PLAN.md §1.2 have been updated. This is exactly the kind of gap a
specification exists to surface, and it argues for drafting the ProVerif model
earlier than Phase 3.

### 13.2 `psk_epoch` bound into the transcript

Draft 0.1 mixed only `suite_id` at step 2, leaving `psk_epoch` — which travels
in cleartext at HandshakeInit offset 10 — unbound. An attacker flipping it
causes the parties to select different PSK epochs and the handshake to fail: an
availability problem rather than a compromise, since there is no wire signal
that selects the zero-PSK fallback (that is local state, §7.3). Binding it
costs nothing and removes an attacker-influenceable input to the key schedule.

Step 2 is now `MixHash(LE16(suite_id) ‖ LE32(psk_epoch))`.

### 13.4 The whole header is bound, not just `suite_id` and `psk_epoch`

Draft 0.2 bound only `suite_id` and `psk_epoch` at step 2. Implementing the
handshake and testing every byte of HandshakeInit for authentication showed
`sender_index` (offset 4) surviving a bit-flip undetected: nothing in the key
schedule covered `type`, the reserved bytes, or `sender_index`.

The consequence was bounded — an attacker rewriting `sender_index` would cause
the responder to address its reply to the wrong session index, which surfaces as
a demultiplexing failure rather than a compromise — but there is no reason to
leave any attacker-controlled header field outside the transcript.

**Both messages now bind their full header prefix**: 14 bytes for
HandshakeInit (step 2) and 12 for HandshakeResponse (step 9a). The responder
binds the bytes **as received**, including reserved fields, so a peer that sets
a reserved byte is detected rather than silently tolerated. This supersedes the
narrower rule in §13.2, which it subsumes.

This is the sort of gap a specification alone does not surface; it took a test
that flipped every byte and demanded rejection.

### 13.5 The retransmission backoff needs a cap and a give-up bound

> **Historical measurements.** These results used the retired two-fragment
> handshake. ADR-0018 retains the retry policy but moves to three fragments
> per message; the same 25 seeds at 40% loss now complete 20 connections.

Draft 0.2's §10 gave `HANDSHAKE_RETRY_INITIAL` as "300 ms, jittered exponential
backoff" and stopped there — no ceiling on the interval, and no total attempt
window. Both matter, and the deficiency only became visible in simulation.

Uncapped doubling from 300 ms reaches minutes within a few attempts, so any
bounded give-up window yields very few tries. Measured in the deterministic
harness: **6 attempts in 15 s, and 2 of 25 seeds failed to connect through 40%
per-datagram loss.** For a protocol whose handshake is two fragments — where a
single attempt needs four datagrams to survive — that is not acceptable
headroom.

Added: **`HANDSHAKE_RETRY_MAX` = 5 s** (the interval WireGuard uses) and
**`HANDSHAKE_GIVE_UP` = 90 s** (WireGuard's `REKEY_ATTEMPT_TIME`). That yields
roughly 20 attempts; at 36% per-attempt success the failure probability falls
from ~7% to ~1e-4, and all 25 seeds then connect.

Implementations MUST jitter the interval. The simulation deliberately does not,
so that runs stay reproducible — but synchronized retries after a shared outage
are a real failure mode on a production network.

### 13.6 The 1280-byte datagram cap applies to handshakes, not to data

Draft 0.2 set `DATAGRAM_MAX` = 1280 B as a universal bound and `TUNNEL_MTU` =
1280 B, while §8 promised that transport messages are never fragmented. **All
three cannot hold.** Sizing the TUN interface is what forced the arithmetic:

```
tunnel packet                        1280
+ transport header (§8)                16
+ AEAD tag                             16
+ fragment header (§5)                 24
                                   ------
UDP payload                          1336   >  1232 available under a 1280 B IP datagram
```

A full-size tunnel packet overflows a minimum-MTU datagram by 104 bytes, so
under Draft 0.2 every large data packet would have fragmented — contradicting
§8 and putting the reassembler, a pre-authentication data structure, on the
hot data path.

**Lowering the tunnel MTU is not available.** Nodes are assigned a ULA IPv6
address (PLAN.md §4.2), and RFC 8200 §5 requires every link carrying IPv6 to
have an MTU of at least 1280. The largest tunnel MTU that fits one 1208-byte
fragment is 1168; an interface at 1168 cannot carry IPv6 at all. Draft 0.2
inherited "1280, as Tailscale uses" without noting that Tailscale's 1280 is the
*inner* MTU sitting inside a ~1380-byte outer datagram, not inside a 1280-byte
one.

So the outer budget is what gives. Restated normatively:

- `HANDSHAKE_DATAGRAM_MAX` = **1232 B** of UDP payload bounds every handshake
  datagram and every datagram belonging to a fragmented message.
- `TRANSPORT_DATAGRAM_MAX` = **1336 B** of UDP payload (1384 B on the wire over
  IPv6) is permitted for an **unfragmented** message only.
- A receiver MUST reject a datagram larger than `HANDSHAKE_DATAGRAM_MAX` whose
  fragment header declares `count > 1`.

That last rule is what preserves §9. The denial-of-service analysis bounds
reassembly memory in units of `FRAGMENT_PAYLOAD_MAX`; because an oversize
datagram is legal only when it is a complete message, **no oversize datagram can
ever enter a reassembly buffer**, and the §9.1 budget is unchanged. Nor is
amplification affected: §6.4's margin is a property of the two handshake
messages, which still fit the minimum MTU.

The cost is real and is accepted here: a path with an MTU below 1384 will
black-hole full-size data packets while handshakes still succeed, which
presents as a working tunnel that stalls on large transfers. This is the classic
MTU black hole, and it is the same exposure Tailscale and WireGuard carry. The
tunnel MTU MUST be operator-configurable, and the value MUST be reported by
`karst status` so the failure is diagnosable rather than mysterious.

**Path MTU discovery (GitHub issue #121, ADR-0019) neither changes nor lowers
any constant on this page.** `TUNNEL_MTU`, `TRANSPORT_DATAGRAM_MAX`,
`HANDSHAKE_DATAGRAM_MAX` and the §9 reassembly budget are exactly as this
section leaves them — there is still nothing smaller to fall back to for real
traffic, and transport messages still never fragment. What it adds lives
entirely in `aven-v1.md` §7.9/§8.4: an RFC 4821-style probe, carried as a new
AVEN message pair rather than a PHREATIC one, that finds out *whether* a given
direct path actually delivers `TRANSPORT_DATAGRAM_MAX` bytes and demotes path
**selection** below the relay when it confirms one that does not. A black hole
is discovered and routed around; it is not shrunk, because — per this section
— it cannot be.

### 13.7 The fragment MAC is keyed by the *recipient*, not by the responder

Draft 0.2's §9.2 gave

```
mac_key = HASH("Karst mac1 v1" ‖ S_r_pk)
```

and left `S_r` to be read as "the responder". Building the node agent showed
that reading is unimplementable, and that the tests had been quietly agreeing
with a variant of it that only works when one side never answers.

Under the responder reading, the key for a session depends on **who initiated
it**. A node with a mix of inbound and outbound sessions must then hold a
different verification key per peer, and — worse — it cannot know which to use
until it has attributed the datagram to a session, which for a `HandshakeInit`
means reassembling and decrypting it first. That inverts §9.1: the fragment MAC
exists precisely so a flood is discarded *before* any state is touched.

Under the recipient reading, every node verifies **every** inbound fragment with
one key, `HASH("Karst mac1 v1" ‖ own static key)`, computed once at startup and
independent of sender, session and role. That is also exactly what WireGuard
does — its `mac1` covers the receiver's static public key in both directions —
so the divergence was accidental rather than considered.

`S_r` therefore means **the recipient of the message**:

| Message | Direction | `mac_key` |
|---|---|---|
| `HandshakeInit` | initiator → responder | `HASH(… ‖ responder's static key)` |
| `HandshakeResponse` | responder → initiator | `HASH(… ‖ initiator's static key)` |
| `CookieReply`* | responder → initiator | `HASH(… ‖ initiator's static key)` |
| transport data | either | `HASH(… ‖ recipient's static key)` |

\* **Corrected by §13.10 — do not follow this row for `CookieReply`.** A
responder issuing one has not resolved the initiator's identity, so it cannot
key anything with a key it does not have; §13.10 gives the key it actually
uses.

**How this went unnoticed.** Every test to date drove the responder by hand
rather than through `Session`, and the hand-written side used the responder's
own key in both directions — so it agreed with itself and with an initiator that
never had to answer anything. The defect was unreachable until a node had to
play both roles, which is the first thing `karstd` does. The simulation harness
now drives both ends through real sessions, which is what closes the gap for
good; a hand-rolled counterparty tests the harness, not the protocol.

### 13.8 The fragment MAC does not cover the payload

> **This change needs review.** It is the only §13 item that alters a security
> construction on performance grounds rather than to fix a defect, and it should
> be on the external-review brief (§14).

Draft 0.2 computed `frag_mac` over the fragment payload. Profiling a node under
load found `sha512_compress` at **23.4% of CPU** — against 2.9% for ChaCha20 and
1.5% for Poly1305. **The filter cost roughly five times the AEAD it gates.**

> The measurement predates §3.1, so the AEAD it was measured against is one no
> suite runs any more. The conclusion only strengthens: AES-256-GCM on hardware
> with AES-NI is cheaper than ChaCha20-Poly1305 in software, so the ratio the
> argument rests on widens rather than narrows. On a node *without* AES-NI it
> narrows, and the finding should be re-measured there before anyone leans on
> the exact figure.

§9.2's own justification for HMAC over the suite hash reads:

> a MAC over ≤1208 bytes costs on the order of 1–2 µs, against the 20–50 µs
> ML-KEM decapsulation it gates, so any modern MAC is comfortably cheap enough

That arithmetic is sound **for the handshake** and was never re-examined for the
data path, where the same MAC runs on every transport packet and gates no
ML-KEM at all — only an AEAD several times cheaper than itself. Amortization
against a cost that is not there.

**Why removing the payload loses nothing.** §9.2 already states what the MAC is:

> `mac1`'s key derives from `S_r_pk`, which is **public**. Anyone who knows the
> responder's static key can compute valid `mac1` values. It is a cheap filter
> against scanning and untargeted flooding […] **not** an authenticator, and it
> provides **no reassembly integrity**.

Each stated property survives:

| Property | Covered payload | Header only |
|---|---|---|
| Filter: forging needs the recipient's public key | yes | **yes** — the key is unchanged |
| Not an authenticator | stated | unchanged |
| No reassembly integrity | stated | unchanged |
| Message integrity | AEAD tag | AEAD tag |

An adversary holding the recipient's public static key could *already* forge a
valid MAC over any payload, because the key is derived from public material.
Against that adversary, hashing the payload bought nothing. Against one without
the key, a valid header MAC is still unforgeable.

**What does change.** An adversary who can *observe* traffic but could not
otherwise derive the key can now capture a valid `(header, mac)` pair and replay
it with a substituted payload, forcing an AEAD open. That is a real if narrow
regression — and note the defender's cost per attack packet still **falls**,
because the AEAD open they can now force is cheaper than the HMAC they
previously had to defeat. The filter was more expensive than the thing it was
filtering, which is the wrong way round for a denial-of-service control.

Accidental corruption is now caught by the AEAD rather than the MAC. Same
outcome, one step later, and the UDP checksum catches most of it first.

**Alternatives considered.** Keyed BLAKE2s (WireGuard's choice) would cut the
constant without changing the shape, but adds a primitive to the agility
registry (ADR-0006) that ADR-0006 exists to keep small. Covering only the
handshake's fragments would leave two rules where one suffices. Constant-cost is
better than cheap-per-byte when the property does not need the bytes.

### 13.9 The fragment MAC hash is fixed at SHA-512, not the suite hash

§9.2 previously said the fragment MAC used the suite hash — HMAC-SHA-512 for
`0x0001`/`0x0002` and HMAC-SHA-384 for the CNSA suite. Implementing it
(ADR-0015 item 1) made that worth a second look, and it does not survive one.

**It is derivable either way.** `mac_key = HASH("Karst mac1 v1" ‖ S_r_pk)` is
keyed by the *recipient's* static key (§13.7), and a node has exactly one static
KEM key whose parameter set fixes its suite class (§3, §4). Both ends therefore
know the recipient's class from `S_r_pk` alone, without reading `suite_id` — the
sender from the netmap, the recipient from its own key. So the suite-dependent
version was implementable; it was simply not worth implementing.

**It buys nothing.** §9.2 states plainly what this MAC is: a filter keyed by
public material, not an authenticator. Anyone holding `S_r_pk` can forge it.
The hash is not a security parameter of the construction, and SHA-512 is a
CNSA 2.0 algorithm in its own right, so a `0x0002` deployment running it is
conforming, not excepted.

**It costs something.** A suite-dependent MAC key means a branch on the
pre-authentication path, two key lengths (48 and 64 bytes) through a type that
exists to be precomputed once per session (§9.2's note on HMAC keying cost), and
a second reason for two nodes to disagree about a value neither can authenticate
anyway. §11 requires silent discard, so that disagreement would present as
handshakes vanishing with no error at either end.

Fixing it at SHA-512 puts it with the other two suite-independent SHA-512 uses:
`peer_id_hint` (§4) and this. All three are computed before, or without, a
suite; the values that protect data all follow the suite.

### 13.3 Formal verification results

ADR-0018 promotes the former no-DH model to `phreatic.{vp,pv}` as the
sole handshake model. There is no DH-broken companion because the protocol
has no DH contribution.

| Model | Scope | Result |
|---|---|---|
| `phreatic.vp` | Sole CNSA handshake | 6/6 queries pass |
| `phreatic-kem-broken.vp` | Broken KEM, secret PSK | 6/6 queries pass |
| `phreatic.pv` | Sole CNSA handshake | 4/4 queries pass |
| `phreatic-kem-broken.pv` | Broken KEM, secret PSK | No completed proof; see model status |

The broken-KEM Verifpal result depends on the secret PSK; it does not
establish a classical hedge or security after compromise of both inputs.
ProVerif's broken-KEM analysis historically does not terminate. A run without
a result proves neither security nor an attack. [Model status and the
investigation](models/README.md) record the limits and reproducible commands.

### 13.10 `CookieReply`'s construction, and a correction to §13.7's table

§6.3 gives `CookieReply`'s wire layout but not `enc_cookie`'s key, and never
said so — an omission surfaced only when §9.1 was actually wired into a
running responder (GitHub issue [#76](https://github.com/karst-net/karst/issues/76)),
which is what implementing an underspecified message tends to do.

**Key derivation.** `enc_cookie = AEAD_ENC(k, nonce, LE32(receiver_index),
cookie)`, where `k = HASH("Karst cookie-reply v1" ‖ S_pk)` and `S_pk` is the
**issuing responder's own** static key — the same convention as `mac1_key`
(§9.2), and for the same reason: it must be computable by a node that has not
resolved anything about who it is answering. `receiver_index` is bound as
associated data so a captured reply cannot be spliced onto a different
attempt's cleartext `receiver_index` field. `nonce` is 16 bytes on the wire
(§6.3) but the suite-independent AEAD this construction uses (AES-256-GCM,
matching §13.9's reasoning for reaching a fixed primitive directly rather than
the suite's) takes 12; the low 12 bytes carry the caller's randomness and the
top 4 are reserved zero, per §2's convention for every other reserved field.

**`receiver_index` is the triggering fragment's `reassembly_id`, not a
message-level `sender_index`.** A responder issuing this under load has not
reassembled the message it answers, so a field that only exists inside the
reassembled body is not available to it; `reassembly_id` lives in the
24-byte fragment header every fragment carries on its own.

**§13.7's table is wrong for this one message type, and deliberately not
followed.** §13.7 gives `CookieReply`'s `frag_mac` as keyed by "the
initiator's static key" — correct for `HandshakeResponse`, where the
responder has by then resolved `peer_id_hint` and knows who it is answering,
but `CookieReply` is issued **before** that resolution; §9.1 exists precisely
so a responder under load need not decapsulate anything to answer a flood.
An implementation cannot sign with a key it does not have. `CookieReply`'s
`frag_mac` is therefore keyed by the **issuing responder's own** static key —
the same key the triggering fragment's `mac1` was already checked against —
and the initiator verifies an inbound `CookieReply` with the `mac1` key it
already holds for that peer, never with the key it verifies everything else
against. Implementations MUST follow this correction, not §13.7's general
row, for `CookieReply` specifically.

### 13.11 Handshake-type fragments cover the payload after all — a correction to §13.8

§14 item 10 asked for the adversarial reading of §13.8 that §13.8's own text
said it needed — a security construction changed on performance grounds,
never checked by anyone but its author. That reading, done during Phase 6's
internal cryptographic review (GitHub issue
[#81](https://github.com/karst-net/karst/issues/81)), found §13.8's argument
correct for `mac1` and for the transport data path, but not for `mac2` on the
two handshake types.

**Where §13.8 still holds.** `mac1`'s key derives from the recipient's
*public* static key, so an adversary who holds it could already forge a
valid `mac1` over any payload before §13.8, covered or not — hashing the
payload bought nothing against that adversary, on any message type.
`TransportData` is the path the 23%-CPU measurement was actually taken
against, and it runs at a volume — every packet of a live session, not a
handful of attempts — where that measurement's conclusion still applies.

**Where it didn't.** `mac2`'s key is the secret, per-source cookie
(§9.3) — the one case where the pre-§13.8 MAC protected something: an
eavesdropper without the cookie could only *replay* a captured `mac2`'d
fragment verbatim, since altering the payload without the key invalidated a
MAC that covered it. Under §13.8's header-only construction, that same
eavesdropper could keep a captured fragment's header and `mac2` bytes
unchanged and substitute *any payload it likes*, producing a fragment that
still verifies as address-validated but was never sent by, nor derivable by,
the address it claims to come from. Traced through the implementation: a
completed reassembly of such a fragment reaches the unconditional ML-KEM
decapsulation `HandshakeInit` processing performs before it resolves
anything about the sender — precisely the expensive operation §9.1's
`LOAD_THRESHOLD`/cookie mechanism exists to gate. §13.8's own regression
paragraph undersold this as merely "forcing an AEAD open"; above the load
threshold, it could force the decapsulation the whole apparatus exists to
prevent, without the eavesdropper ever learning the cookie.

**Resolution.** `HandshakeInit` and `HandshakeResponse` fragments cover the
payload again; `CookieReply` and `TransportData` do not, keeping §13.8's win
where it is actually justified. This costs nothing on the transport path and
is cheap on the handshake path precisely because that path is bounded —
2–3 fragments per attempt (§6.4/§6.5), nowhere near transport volume.
`CookieReply` needed no change: its 40-byte body is already AEAD-protected,
so a tampered one just fails that tag — exactly the narrow, accepted
regression §13.8 describes for the types it still applies to.

§9.2's normative construction and its "what the fragment MAC is, and is not"
note are updated to match. §13.8 is otherwise left as written — it remains
the correct argument for the two message types it was actually measured
against.

### 13.12 The rekey state machine and simultaneous open — §14 item 9 resolved

This draft said nothing about two peers dialing each other at the same
moment, which is not an edge case but the standing behavior of any pair with
reachable addresses on both sides — `connect_all` runs on both nodes at
startup. §12.6 covers what a responder must not do to a *working* session
and was silent on a handshake still in flight. An implementation that
resolved the gap by discarding its own outstanding handshake when it
answered the peer's produced two ends that both reported established and
could not decrypt each other (GitHub issue
[#39](https://github.com/karst-net/karst/issues/39)), measured before the
fix at **9 stalls in 7.8 hours, 253–765 s each, 13% of samples**.

Keeping both handshakes, added at the time, fixed that but traded it for a
standing cost: a pair that keeps two independently-derived key sets
indefinitely, sealing with one and reading the other, pays a second AEAD
attempt on every inbound datagram for the life of the session — noted in
this draft as an open item (§14 item 9) rather than resolved, since
converging on one session needs a tie-break the two ends can compute
identically without another round trip, and that is a normative rule rather
than an implementation choice.

§8.1, added by this entry, gives that tie-break — the higher static KEM
public key's initiator role is the handshake the pair keeps — and the full
state machine around it, closing the item. Found and closed in the same
pass, Phase 6's internal cryptographic review: the eventual-convergence
property (a side whose own handshake completed before it could know a
collision existed corrects itself only on the peer's first authenticated
transport message, never on the strength of the unconfirmed second
`HandshakeInit` that reveals the collision) is not a compromise on the tie-
break's guarantee — it is §12.6's existing rule against trusting an
unauthenticated handshake message applied consistently, and the pair is
fully usable in both directions throughout regardless.

### 13.13 The transport header is now the AAD

Recorded during Bedrock's peer head exchange design (GitHub issue
[#59](https://github.com/karst-net/karst/issues/59)) as a constraint, not a
live defect: `TransportData`'s AEAD call passed an empty AAD, so `type`,
`reserved` and `receiver_index` rode in cleartext with nothing but `counter`
— by virtue of feeding the nonce, not by AAD coverage — resisting tampering.
Flipping any of the other three bytes was undetectable at this layer.

**Why it was harmless, and only currently.** §8 names exactly one transport
type, `0x04`, and `open` rejects anything else outright, so flipping the type
byte only ever turned a valid message into a dropped one. Bedrock's own head
exchange multiplexes inside the *plaintext* on a `0x00` marker instead
(zero is not a legal IP version, so it cannot collide with a tunneled
packet, and the marker is covered by the AEAD like the rest of the body) —
the right choice for that feature, and one that leaves this section's
constraint for the next one to trip over: the obvious way to add a second
outer type is a new value here, and it would not be safe without this fix,
because the AEAD would still verify while having never seen the byte that
picked the handler.

**Resolution.** The full 16-byte header (`type ‖ reserved ‖ receiver_index ‖
counter`) is now the AEAD's associated data on every `TransportData` message,
both directions. This is a wire-format change in name only — the bytes on
the wire are identical, since the header was already being sent in cleartext
immediately before the ciphertext; what changes is that a receiver now
rejects a message whose header was altered in flight instead of silently
demultiplexing on the tampered value. Implemented in
`karst-noise/src/transport.rs`'s `seal`/`open`.

### 13.14 A tie-break loser's fallback, and the initiator keepalive — GitHub issue #516

§13.12's tie-break assumed that the winner completes the very handshake the
loser answered. A privileged end-to-end row
(`a_recipient_reaches_a_subnet_entirely_through_its_peers_gateway_forwarding`)
failed intermittently with both ends `established`, the restarted side
sending, and every datagram failing AEAD at the other — #644's
`decrypt_failures` breakdown showed authentication failures only, no
replays or expiries. An engine-level simulation
(`bins/karstd/tests/restart_race.rs`) reproduced it at 12 in 6,000
schedules: node A restarts and dials; node B's old process answers and A
completes with it; B restarts, a stale copy of A's `HandshakeInit` reaches
the new process, which answers it with keys A never sees; then B's own
handshake — which A did answer — collides with that responder session, and
B, losing the tie-break, discarded the one key set A actually held.

Two rules close it (§8.1): a loser retains its own completed keys until the
kept session authenticates something, falling back to them after
`YIELD_PROOF`; and an initiator sends a keepalive whenever it starts sealing
under keys from its own handshake, which both proves an ordinary loser's
kept session within one round trip and promotes the responder's §12.6
pending set without waiting for traffic. Neither weakens §12.6: the
fallback only ever adopts keys whose `HandshakeResponse` authenticated, and
nothing is trusted on the strength of an unconfirmed `HandshakeInit`. The
same simulation passes 40,000 schedules with the fix, the slowest recovery
5.5 s after the restart.

### 13.15 Keys a dead process answered, and stale retransmissions — GitHub issue #666

The same privileged row failed again after §13.14, with the recipient's
packets failing AEAD at the gateway and the gateway having sent nothing.
§13.14's simulation drives whole engines through one family of schedules; a
session-level explorer (`crates/karst-node/tests/explore.rs`) that restarts
either end at any point, delivers in any order within a bounded delay, loses
up to two datagrams and lets time pass across rekeys stranded the pair in
508 of 40,000 schedules, by four distinct paths. Every one starts from the
same fact: across a restart two processes hold one static key, so a
`HandshakeInit` or `HandshakeResponse` authenticates no matter which of them
sent it.

1. **An end completes its handshake with a response from the peer's dead
   process** — a late answer to a retransmission — and installs keys no live
   process holds, while the restarted peer's own handshake, which this end
   answered and the peer completed, sits decryption-only. This is reached
   both by winning the tie-break and by §13.14's loser fallback, when the
   proof of the kept session arrives after `YIELD_PROOF`.
2. **Retransmissions from two peer processes evict each other.** With one
   remembered answer and one pending set, the interleaving old, new, old
   left the pending set holding the dead process's keys.
3. **An idle responder adopts a stale `HandshakeInit`** and is
   `established` on keys nothing will prove, and never dials.
4. **The initiator's one keepalive is lost** and it has nothing to send; the
   responder keeps sealing under its old session, which after a restart is
   keys only the initiator's previous process held.

§8.1's four additions close them in that order: an unproven live session
yields to keys the peer is using; a responder remembers four answers and two
pending sets; an unproven responder dials; an unconfirmed initiator repeats
its keepalive. Evidence is judged from installation on, because a datagram
from the dead process can land in either slot late. None of these weakens
§12.6: no key set becomes live on the strength of an unconfirmed
`HandshakeInit` — the swap restores keys a transport message authenticated
under, and the responder's dial completes or loses its own handshake. The
explorer passes all 40,000 schedules with the fix.

### 13.16 `receiver_index` names the receiver's slot — GitHub issue #674

Both ends had written their **own** local index into `receiver_index`: the
transport session was built with the local index rather than the one the
peer announced. Nothing read the field until #669 began attributing
transport data from unrecorded source addresses by it, and every test had
two nodes holding each other in the same slot, so the two readings
coincided. With different slots a message from a new address was tried
under another peer's keys and dropped. §8 now states which index the field
carries, and §6.2 the meaning of the response's two index fields; the
response's `receiver_index`, previously always zero, echoes the initiator's.
The change is compatible in both directions: header bytes are bound into
the transcript and the AEAD as received, and no receiver required a
particular value. `bins/karstd/tests/datapath.rs`'s
`receiver_index_names_the_receivers_slot_when_the_two_ends_differ` covers
it with the slots deliberately different.

### 13.17 `timestamp` carries no replay protection

§6.1 said the 12-byte `timestamp` in `enc_ident` was TAI64N "for replay
rejection", after WireGuard. No implementation ever sent a real value, and no
responder checked one: initiators wrote zeros. The Dec 2026 review flagged the
gap. Implementing the claim would not have helped, because §12.5 makes a
`HandshakeInit` forgeable from public keys alone. `enc_ident` is keyed only by
`ss_s`, which anyone holding `S_r` can produce, and the only identity inside it
is `peer_id_hint`, a function of a public key.

So a per-peer "reject a non-increasing timestamp" rule has two possible
readings, and neither works:

- **Raise the stored value when a `HandshakeInit` decrypts.** Anyone can then
  send one forged `HandshakeInit` with a far-future value and lock that peer out
  of every later handshake until the responder forgets its state.
- **Raise it only when the session confirms (§12.6).** This is safe, but it
  stops nothing. A replay of a captured `HandshakeInit` achieves no more than a
  freshly forged one with any timestamp, and forging needs no capture.

What a replayed or forged `HandshakeInit` can cost is already bounded
elsewhere: under load, §9's cookies bound the decapsulation work, and §12.6 forbids a
responder from tearing down a working session, or recording one as
established, before a transport message authenticates. An attacker can
complete neither the response (`ct_ss` needs `S_i`) nor the PSK. §6.1 now
requires zeros on send and that the value be ignored on receipt. The field
stays, so the wire format and every message size are unchanged. A future
suite that authenticates the initiator inside its first message could give the
field a real meaning; that would be a new suite, not a change to `0x0002`.

---

## 14. Open items — this draft is incomplete

| # | Item | Blocks |
|---|---|---|
| 1 | Verifpal model, including zero-PSK downgrade | Phase 1 exit |
| 2 | ProVerif model | **Release gate** (PLAN.md §2.5) |
| ~~3~~ | ~~Test vectors for the full key schedule~~ — **resolved:** [`spec/vectors/phreatic-key-schedule-v1.json`](vectors/phreatic-key-schedule-v1.json) records every §7.1 step for a real PSK and the §7.3 zero-PSK fallback, generated by an implementation independent of `karst-noise` and checked against it in CI | — |
| 4 | `LOAD_THRESHOLD` — needs empirical tuning | Implementation |
| ~~5~~ | ~~Exact MAC construction~~ — **resolved:** HMAC with the suite hash, truncated to 16 B (§9.2) | — |
| 6 | Padding bucket sizes for the transport phase | Metadata posture |
| ~~7~~ | ~~The CNSA suite's key schedule with no DH contribution~~ — **resolved:** the sole ten-step schedule (§7.1) is implemented and tested | — |
| 8 | Out-of-band-KEM variant (ADR-0004 §4) framing | Requires a new design decision |
| ~~9~~ | ~~Rekey state machine — precise transition table, including simultaneous open~~ — **resolved:** §8.1 gives the state machine and the tie-break that converges a simultaneous open onto one session; §13.12 | — |
| ~~10~~ | ~~§13.8 — fragment MAC no longer covers the payload.~~ — **resolved:** the adversarial reading found the argument doesn't hold for `mac2` on the two handshake types; §13.11 restores payload coverage there and leaves §13.8 as written for `CookieReply`/`TransportData` | — |

Items 1 and 2 are gates, not tasks; item 2's base model now passes (§13.3).
Item 5 is resolved, which unblocks implementation of the fragmentation layer.
Item 7 was initially resolved by ADR-0015 and issue #78. ADR-0018 makes that
schedule the only one and promotes its models to `phreatic.{vp,pv}` (§13.3).

**Item 10 was the one to read most skeptically, and it did not fully survive
the reading.** Every other change in §13 fixed something that was wrong;
§13.8 changed a security construction because it was expensive, reasoning
that the property removed was one the construction never provided. That held
for `mac1` and the transport path, and did not hold for `mac2` on the two
handshake types — see §13.11 (GitHub issue
[#81](https://github.com/karst-net/karst/issues/81)), closed during Phase 6's
internal cryptographic review, the same pass that found item 10 needed
answering rather than left as a standing open item.

Item 4 (`LOAD_THRESHOLD`) cannot be settled on paper — it needs measurement
against a real responder under a spoofed-source flood, so it belongs with the
Phase 1 DoS suite rather than here.

**Item 9 grew a concrete gap on 2026-08-20 and is now resolved.** Two nodes
that each know the other's endpoint dial *simultaneously*, which is not an
edge case but the standing behavior of any pair with reachable addresses on
both sides — and this draft said nothing about it. §13.12 tells the story;
§8.1 is the resulting state machine and tie-break.
