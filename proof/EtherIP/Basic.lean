/-
  EtherIP.Basic: bytes, host byte order, and the EtherIP header.

  Models etherip_packet.h and the header handling in etherip.c / node.c of
  https://github.com/as38656/vpp-etherip (commit c49b740), against RFC 3378.
-/
import Std.Tactic.BVDecide

namespace EtherIP

/-- One octet on the wire. -/
abbrev Byte := BitVec 8

/-- Big-endian (network order) 16 bit read of two wire octets. -/
def rd16 (a b : Byte) : Nat := a.toNat * 256 + b.toNat

/-- Big-endian encoding of a 16 bit field.  `BitVec.ofNat` truncates, exactly
    like a C store into a `u16` field: only `n % 65536` is kept. -/
def be16 (n : Nat) : List Byte := [BitVec.ofNat 8 (n / 256), BitVec.ofNat 8 n]

theorem rd16_be16 (n : Nat) :
    rd16 ((be16 n)[0]'(by simp [be16])) ((be16 n)[1]'(by simp [be16])) = n % 65536 := by
  simp only [be16, rd16, List.getElem_cons_zero, List.getElem_cons_succ, BitVec.toNat_ofNat]
  omega

theorem rd16_lt (a b : Byte) : rd16 a b < 65536 := by
  unfold rd16; have := a.isLt; have := b.isLt; omega

/-! ## Host byte order

  The C code stores `clib_host_to_net_u16 (x)` into a `u16` and loads with
  `clib_net_to_host_u16`.  We model both possible hosts. -/

inductive Endian | little | big
  deriving DecidableEq

/-- Memory image of a `u16` store. -/
def storeU16 : Endian → BitVec 16 → List Byte
  | .little, v => [v.extractLsb 7 0, v.extractLsb 15 8]
  | .big,    v => [v.extractLsb 15 8, v.extractLsb 7 0]

/-- Value of a `u16` load from two consecutive octets. -/
def loadU16 : Endian → Byte → Byte → BitVec 16
  | .little, a, b => b ++ a
  | .big,    a, b => a ++ b

/-- `clib_host_to_net_u16` = `clib_net_to_host_u16`. -/
def hton16 : Endian → BitVec 16 → BitVec 16
  | .little, v => v.rotateLeft 8
  | .big,    v => v

/-- Storing `hton (v)` puts the big-endian octets of `v` on the wire, on any host. -/
theorem store_hton (e : Endian) (v : BitVec 16) :
    storeU16 e (hton16 e v) = [v.extractLsb 15 8, v.extractLsb 7 0] := by
  cases e <;> simp only [storeU16, hton16, List.cons.injEq, and_true] <;>
    constructor <;> bv_decide

/-- `ntoh (load a b)` is the network order value of the two octets, on any host. -/
theorem ntoh_load (e : Endian) (a b : Byte) : (hton16 e (loadU16 e a b)).toNat = rd16 a b := by
  have h : hton16 e (loadU16 e a b) = a ++ b := by cases e <;> simp only [hton16, loadU16] <;> bv_decide
  rw [h, BitVec.toNat_append_eq_mul_add]; unfold rd16; rfl

end EtherIP
