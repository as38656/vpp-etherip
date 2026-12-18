/-
  EtherIP.Encap: the outer header written by `etherip_build_rewrite` (the
  midchain rewrite) and `etherip4_fixup` / `etherip6_fixup` (etherip.c).
-/
import EtherIP.Header
import EtherIP.Checksum

namespace EtherIP

@[simp] theorem rd16_ofNat (n : Nat) :
    rd16 (BitVec.ofNat 8 (n / 256)) (BitVec.ofNat 8 n) = n % 65536 := by
  simp only [rd16, BitVec.toNat_ofNat]; omega

structure Ip4Addr where
  a : Byte
  b : Byte
  c : Byte
  d : Byte
  deriving DecidableEq

def Ip4Addr.bytes (x : Ip4Addr) : List Byte := [x.a, x.b, x.c, x.d]

/-- An IPv4 header (no options: `ip_version_and_header_length = 0x45`). -/
structure Ip4Hdr where
  verIhl : Byte
  tos    : Byte
  len    : Nat
  id     : Nat
  ff     : Nat
  ttl    : Byte
  proto  : Byte
  csum   : Nat
  src    : Ip4Addr
  dst    : Ip4Addr

def Ip4Hdr.pre (h : Ip4Hdr) : List Byte :=
  [h.verIhl, h.tos] ++ be16 h.len ++ be16 h.id ++ be16 h.ff ++ [h.ttl, h.proto]
def Ip4Hdr.post (h : Ip4Hdr) : List Byte := h.src.bytes ++ h.dst.bytes

/-- Wire image of the IPv4 header (20 octets). -/
def Ip4Hdr.bytes (h : Ip4Hdr) : List Byte := h.pre ++ be16 h.csum ++ h.post

/-- `ip4_header_checksum`: checksum of all words but the checksum field. -/
def ip4Checksum (h : Ip4Hdr) : Nat := csum (words h.pre ++ words h.post)

theorem Ip4Hdr.pre_length (h : Ip4Hdr) : h.pre.length = 10 := by simp [Ip4Hdr.pre, be16]
theorem Ip4Hdr.bytes_length (h : Ip4Hdr) : h.bytes.length = 20 := by
  simp [Ip4Hdr.bytes, Ip4Hdr.pre, Ip4Hdr.post, Ip4Addr.bytes, be16]

theorem Ip4Hdr.words_bytes (h : Ip4Hdr) :
    words h.bytes = words h.pre ++ (h.csum % 65536) :: words h.post := by
  unfold Ip4Hdr.bytes
  rw [words_append_even _ _ (by simp [h.pre_length, be16]),
    words_append_even _ _ (by simp [h.pre_length]), words_be16]
  simp

theorem ip4Checksum_lt (h : Ip4Hdr) : ip4Checksum h < 65536 := by
  unfold ip4Checksum csum; omega

/-- A header whose checksum field is `ip4_header_checksum` of itself passes
    the receiver's RFC 1071 check. -/
theorem ip4_checksum_valid (h : Ip4Hdr) (hc : h.csum = ip4Checksum h) :
    csumOk (words h.bytes) := by
  rw [h.words_bytes, hc, Nat.mod_eq_of_lt (ip4Checksum_lt h)]
  exact csumOk_insert _ _

/-! ## Tunnel parameters (etherip_tunnel_t) -/

structure Tunnel4 where
  src : Ip4Addr
  dst : Ip4Addr
  hopLimit : Byte   -- already defaulted: `a->hop_limit ? a->hop_limit : 64`
  dscp : Byte
  setDf : Bool

/-- `ip4_header_set_dscp` -/
def setDscp4 (tos dscp : Byte) : Byte := (tos &&& ~~~(0xfc : Byte)) ||| (dscp <<< 2)

def IP_PROTOCOL_ETHERIP : Byte := 97
def IP4_DF : Nat := 0x4000

/-- etherip_build_rewrite, IPv4 branch (the 20 byte IPv4 part). -/
def rewrite4 (t : Tunnel4) : Ip4Hdr :=
  let h : Ip4Hdr := { verIhl := 0x45, tos := setDscp4 0 t.dscp, len := 0, id := 0,
                      ff := if t.setDf then IP4_DF else 0, ttl := t.hopLimit,
                      proto := IP_PROTOCOL_ETHERIP, csum := 0, src := t.src, dst := t.dst }
  { h with csum := ip4Checksum h }

/-- etherip4_fixup.  `idCtr` is `ptd->ip4_id`, `chainLen` is
    `vlib_buffer_length_in_chain` after the rewrite.  Both are stored in u16
    fields, which keeps them modulo 65536. -/
def fixup4 (h : Ip4Hdr) (setDf : Bool) (idCtr chainLen : Nat) : Ip4Hdr :=
  let h1 := if setDf then h else { h with id := idCtr % 65536 }
  let h2 := { h1 with len := chainLen % 65536 }
  { h2 with csum := ip4Checksum h2 }

/-- The IPv4 EtherIP datagram sent for `frame`. -/
def encap4 (e : Endian) (t : Tunnel4) (idCtr : Nat) (frame : List Byte) : List Byte :=
  (fixup4 (rewrite4 t) t.setDf idCtr (22 + frame.length)).bytes ++ txHeaderBytes e ++ frame

/-- The outer IPv4 header of `encap4`. -/
def encap4Hdr (t : Tunnel4) (idCtr L : Nat) : Ip4Hdr := fixup4 (rewrite4 t) t.setDf idCtr (22 + L)

theorem encap4_eq (e : Endian) (t : Tunnel4) (idCtr : Nat) (frame : List Byte) :
    encap4 e t idCtr frame = (encap4Hdr t idCtr frame.length).bytes ++ [0x30, 0x00] ++ frame := by
  simp [encap4, encap4Hdr, txHeaderBytes_eq]

/-! ## Properties of the sent datagram -/

section
variable (t : Tunnel4) (idCtr L : Nat)

@[simp] theorem encap4Hdr_verIhl : (encap4Hdr t idCtr L).verIhl = 0x45 := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_proto : (encap4Hdr t idCtr L).proto = 97 := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_ttl : (encap4Hdr t idCtr L).ttl = t.hopLimit := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_tos : (encap4Hdr t idCtr L).tos = setDscp4 0 t.dscp := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_src : (encap4Hdr t idCtr L).src = t.src := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_dst : (encap4Hdr t idCtr L).dst = t.dst := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_ff : (encap4Hdr t idCtr L).ff = if t.setDf then IP4_DF else 0 := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
@[simp] theorem encap4Hdr_len : (encap4Hdr t idCtr L).len = (22 + L) % 65536 := by
  simp [encap4Hdr, fixup4]
theorem encap4Hdr_id :
    (encap4Hdr t idCtr L).id = if t.setDf then 0 else idCtr % 65536 := by
  simp [encap4Hdr, fixup4, rewrite4]; split <;> rfl
theorem encap4Hdr_csum : (encap4Hdr t idCtr L).csum = ip4Checksum (encap4Hdr t idCtr L) := by
  simp [encap4Hdr, fixup4, ip4Checksum, Ip4Hdr.pre, Ip4Hdr.post]

/-- RFC 791 / 1071: the outer IPv4 header checksum is valid. -/
theorem encap4_checksum_valid : csumOk (words (encap4Hdr t idCtr L).bytes) :=
  ip4_checksum_valid _ (encap4Hdr_csum t idCtr L)

/-- RFC 3378 §2 / §3 step 3: Protocol = 97 (octet 9 of the IPv4 header). -/
theorem encap4_protocol_97 (e : Endian) (frame : List Byte) :
    (encap4 e t idCtr frame)[9]? = some 97 := by
  rw [encap4_eq]; simp [Ip4Hdr.bytes, Ip4Hdr.pre, be16]

/-- RFC 3378 §3 step 1: the EtherIP header (version 3, reserved 0) directly
    follows the IP header, and the frame follows it unchanged (no FCS, no
    padding, nothing appended). -/
theorem encap4_layout (e : Endian) (frame : List Byte) :
    (encap4 e t idCtr frame).take 20 = (encap4Hdr t idCtr frame.length).bytes ∧
    ((encap4 e t idCtr frame).drop 20).take 2 = [0x30, 0x00] ∧
    (encap4 e t idCtr frame).drop 22 = frame ∧
    rfcHeaderOk 0x30 0x00 := by
  rw [encap4_eq]
  have hl := (encap4Hdr t idCtr frame.length).bytes_length
  refine ⟨?_, ?_, ?_, by decide⟩
  · rw [List.append_assoc, List.take_left' hl]
  · rw [List.append_assoc, List.drop_left' hl]; rfl
  · exact List.drop_left' (by simp [hl])

/-- With DF (`set-df`) the datagram is atomic and its ID is 0 (RFC 6864 §4.1). -/
theorem encap4_df (h : t.setDf = true) :
    (encap4Hdr t idCtr L).ff = IP4_DF ∧ (encap4Hdr t idCtr L).id = 0 := by
  simp [encap4Hdr_id, h]

/-- Total Length is right exactly when the datagram fits in 16 bits. -/
theorem encap4_len_correct (hL : L ≤ 65513) : (encap4Hdr t idCtr L).len = 22 + L := by
  simp; omega

theorem encap4_len_wraps (hL : 65513 < L) (hL' : L ≤ 65535) :
    (encap4Hdr t idCtr L).len = 22 + L - 65536 ∧ (encap4Hdr t idCtr L).len < 22 + L := by
  simp; omega
end

/-- DSCP placement (ip4_header_set_dscp from tos 0): DSCP in the upper six
    bits, ECN (low two bits) 0, for every DSCP accepted by the control plane. -/
theorem setDscp4_correct (d : Byte) (hd : d.toNat < 64) :
    (setDscp4 0 d) >>> 2 = d ∧ (setDscp4 0 d) &&& 3 = 0 := by
  have : d < 64#8 := by simp [BitVec.lt_def]; exact hd
  unfold setDscp4; constructor <;> bv_decide

/-! ## IPv6 -/

structure Ip6Addr where
  bytes : List Byte
  len : bytes.length = 16

instance : DecidableEq Ip6Addr := fun x y =>
  if h : x.bytes = y.bytes then isTrue (by cases x; cases y; simp at h; simp [h])
  else isFalse (by intro e; apply h; rw [e])

structure Tunnel6 where
  src : Ip6Addr
  dst : Ip6Addr
  hopLimit : Byte
  dscp : Byte
  setDf : Bool

/-- `clib_host_to_net_u32 (6 << 28)` then `ip6_set_dscp_network_order`. -/
def ip6Word0 (dscp : Byte) : BitVec 32 :=
  ((6#32 <<< 28) &&& 0xf03fffff) ||| ((dscp.zeroExtend 32) <<< 22)

theorem ip6Word0_correct (d : Byte) (hd : d.toNat < 64) :
    (ip6Word0 d).extractLsb 31 28 = 6 ∧            -- version
    (ip6Word0 d).extractLsb 27 22 = d.extractLsb 5 0 ∧ -- DSCP
    (ip6Word0 d).extractLsb 21 20 = 0 ∧            -- ECN (RFC 9601 §4: not set)
    (ip6Word0 d).extractLsb 19 0 = 0 := by         -- flow label
  have : d < 64#8 := by simp [BitVec.lt_def]; exact hd
  unfold ip6Word0; refine ⟨?_, ?_, ?_, ?_⟩ <;> bv_decide

/-- Hop limit written by etherip_build_rewrite. -/
def rewrite6Hop (t : Tunnel6) : Nat :=
  if t.setDf then min (t.hopLimit.toNat + 1) 255 else t.hopLimit.toNat

/-- etherip6_fixup: with set-df the buffer is *not* locally originated. -/
def fixup6LocallyOriginated (t : Tunnel6) : Bool := !t.setDf

/-- ip6-rewrite (VPP, ip6_forward.c): decrements the hop limit of packets that
    are not locally originated. -/
def ip6RewriteHop (locallyOriginated : Bool) (hop : Nat) : Nat :=
  if locallyOriginated then hop else hop - 1

/-- Hop limit on the wire. -/
def wireHop6 (t : Tunnel6) : Nat := ip6RewriteHop (fixup6LocallyOriginated t) (rewrite6Hop t)

/-- The configured hop limit is sent, except for set-df with hop limit 255. -/
theorem wireHop6_correct (t : Tunnel6) (h : ¬ (t.setDf = true ∧ t.hopLimit.toNat = 255)) :
    wireHop6 t = t.hopLimit.toNat := by
  have := t.hopLimit.isLt
  unfold wireHop6 ip6RewriteHop fixup6LocallyOriginated rewrite6Hop
  cases hs : t.setDf <;> simp_all <;> omega

/-- FINDING (documented as "interim" in etherip.c): set-df + hop-limit 255
    sends 254. -/
theorem wireHop6_255_setDf (t : Tunnel6) (h1 : t.setDf = true) (h2 : t.hopLimit.toNat = 255) :
    wireHop6 t = 254 := by
  unfold wireHop6 ip6RewriteHop fixup6LocallyOriginated rewrite6Hop; simp [h1, h2]

/-- Payload Length written by etherip6_fixup: chain length - 40, in a u16. -/
def fixup6PayloadLen (L : Nat) : Nat := (42 + L - 40) % 65536

theorem fixup6PayloadLen_correct (L : Nat) (hL : L ≤ 65533) : fixup6PayloadLen L = L + 2 := by
  unfold fixup6PayloadLen; omega

/-- The IPv6 EtherIP datagram (fixed header, then EtherIP header, then frame). -/
def ip6Hdr (t : Tunnel6) (L : Nat) : List Byte :=
  [(ip6Word0 t.dscp).extractLsb 31 24, (ip6Word0 t.dscp).extractLsb 23 16,
   (ip6Word0 t.dscp).extractLsb 15 8, (ip6Word0 t.dscp).extractLsb 7 0]
  ++ be16 (fixup6PayloadLen L) ++ [IP_PROTOCOL_ETHERIP, BitVec.ofNat 8 (wireHop6 t)]
  ++ t.src.bytes ++ t.dst.bytes

theorem ip6Hdr_length (t : Tunnel6) (L : Nat) : (ip6Hdr t L).length = 40 := by
  simp [ip6Hdr, be16, t.src.len, t.dst.len]

def encap6 (e : Endian) (t : Tunnel6) (frame : List Byte) : List Byte :=
  ip6Hdr t frame.length ++ txHeaderBytes e ++ frame

theorem encap6_layout (e : Endian) (t : Tunnel6) (frame : List Byte) :
    (encap6 e t frame)[6]? = some 97 ∧
    ((encap6 e t frame).drop 40).take 2 = [0x30, 0x00] ∧
    (encap6 e t frame).drop 42 = frame := by
  have hl := ip6Hdr_length t frame.length
  refine ⟨by simp [encap6, ip6Hdr, be16, IP_PROTOCOL_ETHERIP], ?_, ?_⟩
  · simp only [encap6, txHeaderBytes_eq, List.append_assoc]
    rw [List.drop_left' hl]; rfl
  · simp only [encap6, txHeaderBytes_eq]
    exact List.drop_left' (by simp [hl])

end EtherIP