/-
  EtherIP.Findings: counterexamples for the defects found, and a proved fix
  for the chained buffer one.
-/
import EtherIP.RoundTrip

namespace EtherIP

/-! ## Finding 1: chained buffers keep bytes that follow the IP datagram

  node.c trims the buffer to `frame_len` only when `VLIB_BUFFER_NEXT_PRESENT`
  is clear.  When the chain is longer than the IP datagram (link layer
  padding / trailer, an FCS kept by the NIC, or crafted trailing bytes), the
  extra octets are delivered as part of the frame.  RFC 3378 §4 step 2: the
  extracted frame is the encapsulated frame and MUST NOT include an FCS. -/

/-- A 36 octet IPv4 EtherIP datagram (20 + 2 + 14) in the first segment. -/
def exB0 : List Byte :=
  [0x45, 0, 0, 36, 0, 0, 0, 0, 64, 97, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2] ++
  [0x30, 0x00] ++ List.replicate 14 0xaa

/-- ... followed by a second segment holding 4 octets after the datagram (e.g.
    an FCS the NIC did not strip). -/
def exTail : List Byte := [0xde, 0xad, 0xbe, 0xef]

def exEnv : RxEnv := { endian := .little, allow := true, db := fun _ => some ⟨7, true⟩ }

theorem finding1_chain_trailer_delivered :
    rxImpl exEnv false 0 [exB0, exTail] = .deliver 7 [List.replicate 14 0xaa, exTail] ∧
    specFrame false [exB0, exTail] = List.replicate 14 0xaa ∧
    ([List.replicate 14 0xaa, exTail].flatten).length = 18 := by
  refine ⟨rfl, by decide, by decide⟩

/-- The same datagram in one buffer is trimmed correctly (no defect). -/
theorem finding1_single_ok :
    rxImpl exEnv false 0 [exB0 ++ exTail] = .deliver 7 [List.replicate 14 0xaa] := rfl

/-! ### Fix: trim the whole chain to `frame_len` -/

/-- Model of the proposed `etherip_trim_chain`: walk the chain, cut the
    segment where `len` is reached and free the rest. -/
def trimChain : Nat → List (List Byte) → List (List Byte)
  | _, [] => []
  | n, s :: rest => if n ≤ s.length then [s.take n] else s :: trimChain (n - s.length) rest

theorem trimChain_flatten : ∀ (n : Nat) (segs : List (List Byte)),
    (trimChain n segs).flatten = segs.flatten.take n
  | _, [] => by simp [trimChain]
  | n, s :: rest => by
    unfold trimChain; split
    · rename_i h; simp [List.take_append, List.take_of_length_le, h,
        Nat.sub_eq_zero_of_le h]
    · rename_i h
      rw [List.flatten_cons, List.flatten_cons, trimChain_flatten (n - s.length) rest,
        List.take_append, List.take_of_length_le (by omega : s.length ≤ n)]

/-- Every delivered packet passed the length check of step 1. -/
theorem rxWith_deliver_len (env : RxEnv) (isIp6 : Bool) (fib : Nat) (segs : List (List Byte))
    (look : Key → Option TunInfo) (sw : Nat) (c : List (List Byte))
    (h : rxWith env isIp6 fib segs look = .deliver sw c) :
    (parseOuter isIp6 (segs.headD [])).hdrLen + 16 ≤ (segs.headD []).length := by
  unfold rxWith at h
  cases ha : env.allow <;>
    simp only [ha, Bool.not_false, Bool.not_true, ↓reduceIte, Bool.false_eq_true] at h
  · cases h
  · by_cases hA : (parseOuter isIp6 (segs.headD [])).payloadLen < MIN_PAYLOAD ∨
        (parseOuter isIp6 (segs.headD [])).payloadLen >
          ((segs.map List.length).sum : Int) - (parseOuter isIp6 (segs.headD [])).hdrLen ∨
        ((segs.headD []).length : Int) < (parseOuter isIp6 (segs.headD [])).hdrLen + MIN_PAYLOAD
    · rw [if_pos hA] at h; cases h
    · simp only [MIN_PAYLOAD] at hA; omega

/-- node.c with the fix: step 5 trims the chain instead of only an unchained
    buffer. -/
def rxFixed (env : RxEnv) (isIp6 : Bool) (fib : Nat) (segs : List (List Byte)) : RxResult :=
  match rxImpl env isIp6 fib segs with
  | .deliver sw _ =>
    let o := parseOuter isIp6 (segs.headD [])
    .deliver sw (trimChain (o.payloadLen.toNat - 2) ((segs.headD []).drop (o.hdrLen + 2) :: segs.tail))
  | r => r

/-- With the fix, every delivered frame is exactly the encapsulated frame,
    for every buffer chain. -/
theorem rxFixed_exact (env : RxEnv) (isIp6 : Bool) (fib : Nat) (segs : List (List Byte))
    (sw : Nat) (c : List (List Byte)) (h : rxFixed env isIp6 fib segs = .deliver sw c) :
    c.flatten = specFrame isIp6 segs := by
  unfold rxFixed at h
  split at h
  · rename_i sw' c' himpl
    cases h
    rw [trimChain_flatten]
    -- the first segment holds at least the outer header + 2 (length check)
    have hb : (parseOuter isIp6 (segs.headD [])).hdrLen + 2 ≤ (segs.headD []).length := by
      have := rxWith_deliver_len _ _ _ _ _ _ _ himpl; omega
    cases segs with
    | nil => simp at hb
    | cons s rest =>
      simp only [specFrame, List.headD_cons, List.tail_cons, List.flatten_cons] at hb ⊢
      rw [List.drop_append_of_le_length hb]
  · rename_i hnot
    exact (hnot _ _ h).elim

theorem finding1_fixed :
    rxFixed exEnv false 0 [exB0, exTail] = .deliver 7 [List.replicate 14 0xaa] := rfl

/-! ## Finding 2: 16 bit length fields wrap for frames > 65513 (IPv4) /
    > 65533 (IPv6) octets

  etherip4_fixup / etherip6_fixup store `vlib_buffer_length_in_chain` into
  u16 fields without a check.  adj-l2-midchain only checks the frame against
  the tunnel MTU (`max_l3_packet_bytes`, a u16, so up to 65535 after
  `set interface mtu packet 65535 etherip0`). -/

theorem finding2_ip4_len_wraps (t : Tunnel4) (idCtr : Nat) :
    (encap4Hdr t idCtr 65514).len = 0 := by simp

/-- ... which every receiver drops (Total Length < 20, ip4-input TOO_SHORT). -/
theorem finding2_ip4_len_invalid (t : Tunnel4) (idCtr L : Nat) (h1 : 65513 < L) (h2 : L ≤ 65535) :
    (encap4Hdr t idCtr L).len < 20 + 2 + 14 := by simp; omega

theorem finding2_ip6_len_wraps : fixup6PayloadLen 65534 = 0 := by decide

/-! ## Finding 3 (documented as interim): IPv6 set-df with hop-limit 255 sends
    254 — see `wireHop6_255_setDf` in EtherIP.Encap. -/

/-! ## Finding 4: IPv4 Identification with per-thread counters

  Within one thread, IDs do not repeat for 65536 consecutive datagrams.
  Across threads sending on the same tunnel (same src/dst/protocol), they can
  repeat immediately (RFC 6864 §4.3 asks for no repetition within MDL). -/

def ip4Id (seed n : Nat) : Nat := (seed + n) % 65536

theorem ip4Id_thread_unique (seed i j : Nat) (hij : i < j) (hj : j < i + 65536) :
    ip4Id seed i ≠ ip4Id seed j := by
  unfold ip4Id; omega

theorem ip4Id_cross_thread_collision (s : Nat) :
    ip4Id s 1 = ip4Id (s + 1) 0 := by
  unfold ip4Id; omega

end EtherIP