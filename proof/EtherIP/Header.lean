/-
  EtherIP.Header: the 16 bit EtherIP header (RFC 3378 §2, §3 step 1, §4 step 1).
-/
import EtherIP.Basic

namespace EtherIP

/-! ## RFC 3378 §2, Figure 2

  Bits are numbered from the most significant bit of the first octet
  (RFC 791 convention), so bits 0-3 (VERSION) are the high nibble of octet 0
  and bits 4-15 (RESERVED) are the low nibble of octet 0 and all of octet 1. -/

/-- VERSION field (bits 0-3) of a received header. -/
def rfcVersion (o0 : Byte) : BitVec 4 := o0.extractLsb 7 4

/-- RESERVED field (bits 4-15) of a received header. -/
def rfcReserved (o0 o1 : Byte) : BitVec 12 := o0.extractLsb 3 0 ++ o1

/-- RFC 3378 §4 step 1: version 3 and reserved 0, otherwise MUST be discarded. -/
def rfcHeaderOk (o0 o1 : Byte) : Prop := rfcVersion o0 = 3 ∧ rfcReserved o0 o1 = 0

instance (o0 o1 : Byte) : Decidable (rfcHeaderOk o0 o1) := by
  unfold rfcHeaderOk; infer_instance

/-! ## Implementation (etherip_packet.h) -/

/-- `ETHERIP_HEADER_VALUE` -/
def HEADER_VALUE : BitVec 16 := 0x3000
/-- `ETHERIP_VERSION` -/
def VERSION : Nat := 3

/-- The STATIC_ASSERT in etherip_packet.h holds. -/
theorem static_assert_version : HEADER_VALUE.toNat >>> 12 = VERSION := by decide

/-- Octets written by `eip->ver_res = clib_host_to_net_u16 (ETHERIP_HEADER_VALUE)`
    (etherip_build_rewrite). -/
def txHeaderBytes (e : Endian) : List Byte := storeU16 e (hton16 e HEADER_VALUE)

/-- The sender writes `0x30 0x00` on any host. -/
theorem txHeaderBytes_eq (e : Endian) : txHeaderBytes e = [0x30, 0x00] := by
  unfold txHeaderBytes; rw [store_hton]; decide

/-- RFC 3378 §3 step 1: VERSION MUST be 3, RESERVED MUST be 0. -/
theorem tx_header_rfc (e : Endian) : rfcHeaderOk 0x30 0x00 ∧ txHeaderBytes e = [0x30, 0x00] :=
  ⟨by decide, txHeaderBytes_eq e⟩

/-- The receive check of node.c step 2:
    `clib_net_to_host_u16 (eip->ver_res) != ETHERIP_HEADER_VALUE` ⇒ drop. -/
def rxHeaderAccept (e : Endian) (o0 o1 : Byte) : Bool :=
  hton16 e (loadU16 e o0 o1) == HEADER_VALUE

/-- The implementation accepts exactly the headers RFC 3378 §4 allows, on any
    host byte order: nothing that the RFC says MUST be discarded is accepted,
    and nothing valid is dropped. -/
theorem rxHeaderAccept_iff_rfc (e : Endian) (o0 o1 : Byte) :
    rxHeaderAccept e o0 o1 = true ↔ rfcHeaderOk o0 o1 := by
  unfold rxHeaderAccept rfcHeaderOk rfcVersion rfcReserved HEADER_VALUE
  cases e <;> simp only [hton16, loadU16, beq_iff_eq] <;> bv_decide

/-- In network order arithmetic: accepted iff the 16 bit value is 0x3000. -/
theorem rxHeaderAccept_iff_rd16 (e : Endian) (o0 o1 : Byte) :
    rxHeaderAccept e o0 o1 = true ↔ rd16 o0 o1 = 0x3000 := by
  unfold rxHeaderAccept
  rw [beq_iff_eq, ← ntoh_load e o0 o1]
  constructor
  · intro h; rw [h]; decide
  · intro h; apply BitVec.eq_of_toNat_eq; rw [h]; decide

/-- The pre-RFC (XET style) header `0x03 0x00` is rejected (README: known limitation). -/
theorem pre_rfc_header_rejected (e : Endian) : rxHeaderAccept e 0x03 0x00 = false := by
  cases e <;> decide

end EtherIP
