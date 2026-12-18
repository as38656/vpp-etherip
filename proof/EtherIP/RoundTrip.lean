/-
  EtherIP.RoundTrip: a frame sent through `encap4` / `encap6` is delivered
  unchanged by the peer's `etherip_input` (the peer's tunnel is the mirror
  image: its src is our dst and its dst is our src).
-/
import EtherIP.Decap

namespace EtherIP

theorem accept_3000 (e : Endian) : rxHeaderAccept e 48#8 0#8 = true :=
  (rxHeaderAccept_iff_rd16 e _ _).2 (by decide)

/-- IPv4 round trip.  `e` is the sender's host byte order, `env.endian` the
    receiver's: they may differ. -/
theorem roundtrip4 (e : Endian) (t : Tunnel4) (idCtr : Nat) (frame : List Byte)
    (env : RxEnv) (fib sw : Nat)
    (hmin : 14 ≤ frame.length) (hmax : frame.length ≤ 65513)
    (hallow : env.allow = true)
    (hdb : env.db ⟨t.dst.bytes, t.src.bytes, fib, false⟩ = some ⟨sw, true⟩) :
    rxImpl env false fib [encap4 e t idCtr frame] = .deliver sw [frame] := by
  rw [encap4_eq]
  generalize hh : encap4Hdr t idCtr frame.length = h
  have hv : h.verIhl = 0x45 := by rw [← hh]; simp
  have hlen : h.len = 22 + frame.length := by rw [← hh]; simp; omega
  have hs : h.src = t.src := by rw [← hh]; simp
  have hd : h.dst = t.dst := by rw [← hh]; simp
  obtain ⟨s0, s1, s2, s3⟩ := t.src
  obtain ⟨d0, d1, d2, d3⟩ := t.dst
  obtain ⟨v, tos, len, id, ff, ttl, proto, cs, src, dst⟩ := h
  simp only at hv hlen hs hd; subst hv hlen hs hd
  simp only [Ip4Addr.bytes] at hdb
  unfold rxImpl rxWith lookupResult parseOuter
  simp [Ip4Hdr.bytes, Ip4Hdr.pre, Ip4Hdr.post, Ip4Addr.bytes, be16, slice, MIN_PAYLOAD,
    hallow, accept_3000, hdb]
  have hm : ((22 + (frame.length : Int)) % 65536) = 22 + frame.length := by omega
  have hk : ((22 + (frame.length : Int)) - 20).toNat - 2 = frame.length := by omega
  rw [hm, if_neg (by omega)]
  simp [hk]

/-- IPv6 round trip. -/
theorem roundtrip6 (e : Endian) (t : Tunnel6) (frame : List Byte)
    (env : RxEnv) (fib sw : Nat)
    (hmin : 14 ≤ frame.length) (hmax : frame.length ≤ 65533)
    (hallow : env.allow = true)
    (hdb : env.db ⟨t.dst.bytes, t.src.bytes, fib, true⟩ = some ⟨sw, true⟩) :
    rxImpl env true fib [encap6 e t frame] = .deliver sw [frame] := by
  have h1 := t.src.len; have h2 := t.dst.len
  have hp := fixup6PayloadLen_correct frame.length hmax
  unfold rxImpl rxWith lookupResult parseOuter encap6
  simp only [txHeaderBytes_eq]
  generalize hH : ip6Hdr t frame.length = H
  have hHl : H.length = 40 := by rw [← hH]; exact ip6Hdr_length _ _
  have g4 : H.getD 4 0 = BitVec.ofNat 8 ((frame.length + 2) / 256) := by
    rw [← hH]; simp [ip6Hdr, be16, hp]
  have g5 : H.getD 5 0 = BitVec.ofNat 8 (frame.length + 2) := by
    rw [← hH]; simp [ip6Hdr, be16, hp]
  have gs : slice H 8 16 = t.src.bytes := by
    rw [← hH]; simp [ip6Hdr, be16, slice, List.take_append, h1]
  have gd : slice H 24 16 = t.dst.bytes := by
    rw [← hH]; simp [ip6Hdr, be16, slice, List.drop_append, h1, h2, List.take_of_length_le]
  have gl : ∀ (x : List Byte) (i : Nat), i < 40 → (H ++ x).getD i 0 = H.getD i 0 := by
    intro x i hi; simp [List.getD_eq_getElem?_getD, List.getElem?_append_left (by omega : i < H.length)]
  have gr : ∀ (x : List Byte) (i : Nat), (H ++ x).getD (40 + i) 0 = x.getD i 0 := by
    intro x i; simp [List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega : H.length ≤ 40 + i), hHl]
  have sl : ∀ (x : List Byte) (o : Nat), o + 16 ≤ 40 → slice (H ++ x) o 16 = slice H o 16 := by
    intro x o ho
    rw [slice, slice, List.drop_append_of_le_length (by omega),
      List.take_append_of_le_length (by simp; omega)]
  have dr : (H ++ ([48#8, 0#8] ++ frame)).drop (40 + 2) = frame := by
    rw [← List.append_assoc]; exact List.drop_left' (by simp [hHl])
  simp only [List.headD_cons, List.append_assoc, gl _ 4 (by omega), gl _ 5 (by omega), g4, g5,
    rd16_ofNat, sl _ 8 (by omega), sl _ 24 (by omega), gs, gd, hdb, hallow,
    List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, List.length_append, hHl,
    List.tail_cons, MIN_PAYLOAD]
  have g40 := gr ([48#8, 0#8] ++ frame) 0
  have g41 := gr ([48#8, 0#8] ++ frame) 1
  simp only [Nat.add_zero] at g40
  simp only [g40, g41, List.cons_append, List.getD_cons_zero, List.getD_cons_succ, accept_3000, dr]
  have hm : (frame.length + 2) % 65536 = frame.length + 2 := by omega
  simp [hm]
  have hk : ((frame.length : Int) + 2).toNat - 2 = frame.length := by omega
  rw [if_neg (by omega)]
  have e40 : (H ++ 48#8 :: 0#8 :: frame)[40]?.getD 0#8 = 48#8 := by
    rw [List.getElem?_append_right (by omega)]; simp [hHl]
  have e41 : (H ++ 48#8 :: 0#8 :: frame)[41]?.getD 0#8 = 0#8 := by
    rw [List.getElem?_append_right (by omega)]; simp [hHl]
  have d42 : List.drop 42 (H ++ 48#8 :: 0#8 :: frame) = frame := by simpa using dr
  rw [e40, e41, accept_3000, hdb]
  simp [hk, d42]

end EtherIP