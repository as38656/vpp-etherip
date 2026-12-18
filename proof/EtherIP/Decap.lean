/-
  EtherIP.Decap: `etherip_input` (node.c) for one packet, plus the per frame
  tunnel cache, against RFC 3378 §4.

  A packet is a buffer chain `segs` (list of segments); the first segment
  starts at the outer IP header (`ip[46]-local` hands over the IP header).
-/
import EtherIP.Encap

namespace EtherIP

/-- etherip_tunnel_key_t: (local = outer dst, remote = outer src, fib, is_ip6). -/
structure Key where
  loc : List Byte
  rem : List Byte
  fib : Nat
  isIp6 : Bool
  deriving DecidableEq

structure TunInfo where
  sw : Nat
  up : Bool

structure RxEnv where
  endian : Endian
  allow : Bool
  db : Key → Option TunInfo

inductive RxErr | policy | tooShort | badHeader | noSuchTunnel | tunnelDown
  deriving DecidableEq, Repr

inductive RxResult
  | drop (e : RxErr)
  | deliver (sw : Nat) (chain : List (List Byte))

def slice (l : List Byte) (off n : Nat) : List Byte := (l.drop off).take n

/-- Fields that node.c reads from the outer header in the first segment. -/
structure Outer where
  hdrLen : Nat
  payloadLen : Int
  src : List Byte
  dst : List Byte

def parseOuter (isIp6 : Bool) (b0 : List Byte) : Outer :=
  if isIp6 then
    { hdrLen := 40, payloadLen := rd16 (b0.getD 4 0) (b0.getD 5 0),
      src := slice b0 8 16, dst := slice b0 24 16 }
  else
    let hl := ((b0.getD 0 0).toNat % 16) * 4          -- ip4_header_bytes
    { hdrLen := hl, payloadLen := (rd16 (b0.getD 2 0) (b0.getD 3 0) : Int) - hl,
      src := slice b0 12 4, dst := slice b0 16 4 }

/-- Tunnel lookup step (hash_get_mem); abstracted so that the cache can be
    proved transparent separately. -/
def lookupResult (db : Key → Option TunInfo) (k : Key) : Option TunInfo := db k

def MIN_PAYLOAD : Int := 2 + 14  -- sizeof (etherip_header_t) + sizeof (ethernet_header_t)

/-- One iteration of the loop in `etherip_input`, with lookup result `look`. -/
def rxWith (env : RxEnv) (isIp6 : Bool) (fib : Nat) (segs : List (List Byte))
    (look : Key → Option TunInfo) : RxResult :=
  let b0 := segs.headD []
  let o := parseOuter isIp6 b0
  let availLen : Int := ((segs.map List.length).sum : Int) - o.hdrLen
  -- 0. policy
  if !env.allow then .drop .policy
  -- 1. length
  else if o.payloadLen < MIN_PAYLOAD ∨ o.payloadLen > availLen ∨
          (b0.length : Int) < o.hdrLen + MIN_PAYLOAD then .drop .tooShort
  -- 2. header
  else if !rxHeaderAccept env.endian (b0.getD o.hdrLen 0) (b0.getD (o.hdrLen + 1) 0) then
    .drop .badHeader
  else
  -- 3. lookup
  match look ⟨o.dst, o.src, fib, isIp6⟩ with
  | none => .drop .noSuchTunnel
  | some ti =>
  -- 4. admin state
    if !ti.up then .drop .tunnelDown
    else
  -- 5. decap: vlib_buffer_advance, then trim only an unchained buffer
      let frameLen := o.payloadLen.toNat - 2
      let b0' := b0.drop (o.hdrLen + 2)
      let rest := segs.tail
      let b0'' := if rest = [] ∧ b0'.length > frameLen then b0'.take frameLen else b0'
      .deliver ti.sw (b0'' :: rest)

def rxImpl (env : RxEnv) (isIp6 : Bool) (fib : Nat) (segs : List (List Byte)) : RxResult :=
  rxWith env isIp6 fib segs (lookupResult env.db)

/-- RFC 3378 §4 + IP: the frame is the IP payload after the 2 byte EtherIP
    header, i.e. exactly `payloadLen - 2` octets (anything after the IP
    datagram is link layer padding, not part of the datagram). -/
def specFrame (isIp6 : Bool) (segs : List (List Byte)) : List Byte :=
  let o := parseOuter isIp6 (segs.headD [])
  ((segs.flatten).drop (o.hdrLen + 2)).take (o.payloadLen.toNat - 2)

/-! ## Soundness w.r.t. RFC 3378 §4 step 1 (all inputs, chained or not) -/

/-- Whatever the lookup returns, a delivered packet had a valid EtherIP
    header: frames with other values are always discarded (MUST). -/
theorem rx_delivers_only_valid_header (env : RxEnv) (isIp6 : Bool) (fib : Nat)
    (segs : List (List Byte)) (look : Key → Option TunInfo) (sw : Nat) (c : List (List Byte))
    (h : rxWith env isIp6 fib segs look = .deliver sw c) :
    rfcHeaderOk ((segs.headD []).getD (parseOuter isIp6 (segs.headD [])).hdrLen 0)
                ((segs.headD []).getD ((parseOuter isIp6 (segs.headD [])).hdrLen + 1) 0) := by
  rw [← rxHeaderAccept_iff_rfc env.endian]
  cases hb : rxHeaderAccept env.endian ((segs.headD []).getD (parseOuter isIp6 (segs.headD [])).hdrLen 0)
                ((segs.headD []).getD ((parseOuter isIp6 (segs.headD [])).hdrLen + 1) 0)
  · exfalso
    unfold rxWith at h
    simp only [hb, Bool.not_false] at h
    split at h
    · cases h
    · split at h <;> simp at h
  · rfl

/-- `set etherip allow off` drops everything, before any other check. -/
theorem rx_policy_first (env : RxEnv) (h : env.allow = false) isIp6 fib segs look :
    rxWith env isIp6 fib segs look = .drop .policy := by
  simp [rxWith, h]

/-- An invalid EtherIP header is dropped as `bad EtherIP header`. -/
theorem rx_bad_header_dropped (env : RxEnv) isIp6 fib segs look
    (hlen : rxWith env isIp6 fib segs look ≠ .drop .tooShort)
    (hpol : env.allow = true)
    (hbad : ¬ rfcHeaderOk ((segs.headD []).getD (parseOuter isIp6 (segs.headD [])).hdrLen 0)
                          ((segs.headD []).getD ((parseOuter isIp6 (segs.headD [])).hdrLen + 1) 0)) :
    rxWith env isIp6 fib segs look = .drop .badHeader := by
  have hb := (not_congr (rxHeaderAccept_iff_rfc env.endian _ _)).2 hbad
  simp only [Bool.not_eq_true] at hb
  unfold rxWith at hlen ⊢
  simp only [hpol, hb] at hlen ⊢
  split <;> simp_all

/-! ## Exact extraction for an unchained buffer -/

theorem rx_single_buffer_exact (env : RxEnv) (isIp6 : Bool) (fib : Nat) (b0 : List Byte)
    (sw : Nat) (c : List (List Byte)) (h : rxImpl env isIp6 fib [b0] = .deliver sw c) :
    c.flatten = specFrame isIp6 [b0] ∧ (c.flatten.length : Int) = (parseOuter isIp6 b0).payloadLen - 2 := by
  unfold rxImpl rxWith at h
  simp only [List.headD_cons, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil,
    List.tail_cons] at h
  split at h; · cases h
  split at h; · cases h
  rename_i _ hl
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  cases h
  simp only [specFrame, List.headD_cons, List.flatten_cons, List.flatten_nil, List.append_nil]
  generalize parseOuter isIp6 b0 = o at hl ⊢
  simp only [MIN_PAYLOAD] at hl
  by_cases hgt : (b0.drop (o.hdrLen + 2)).length > o.payloadLen.toNat - 2
  · rw [if_pos (by simp only [true_and]; exact hgt)]
    refine ⟨rfl, ?_⟩
    simp only [List.length_take, List.length_drop] at hgt ⊢
    omega
  · rw [if_neg (by simp only [true_and]; exact hgt)]
    simp only [List.length_drop] at hgt
    refine ⟨(List.take_of_length_le (by simp; omega)).symm, ?_⟩
    simp only [List.length_drop]; omega

/-! ## The per-frame tunnel cache (cached_key / cached_tun_sw_if_index /
    cached_tun_is_up) is transparent -/

structure Cache where
  key : Option Key   -- `none` models the all-ones initial key (is_ip6 = 0xff)
  sw  : Option Nat   -- `none` models ~0
  up  : Bool

def cacheStep (db : Key → Option TunInfo) (c : Cache) (k : Key) : Cache :=
  if c.key = some k then c
  else match db k with
    | some ti => ⟨some k, some ti.sw, ti.up⟩
    | none    => ⟨some k, none, c.up⟩   -- cached_tun_is_up is left stale on a miss

def cacheView (c : Cache) : Option TunInfo := c.sw.map (fun sw => ⟨sw, c.up⟩)

def CacheInv (db : Key → Option TunInfo) (c : Cache) : Prop :=
  ∀ k, c.key = some k → cacheView c = (db k).map (fun ti => ⟨ti.sw, ti.up⟩)

theorem cacheInv_init (db) (u : Bool) : CacheInv db ⟨none, none, u⟩ := by
  intro k h; cases h

theorem cacheStep_inv (db) (c : Cache) (k : Key) (hc : CacheInv db c) :
    CacheInv db (cacheStep db c k) ∧
    cacheView (cacheStep db c k) = (db k).map (fun ti => ⟨ti.sw, ti.up⟩) := by
  unfold cacheStep
  split
  · rename_i h; exact ⟨hc, hc k h⟩
  · cases hdb : db k with
    | none =>
      refine ⟨?_, by simp [cacheView]⟩
      intro k' hk
      simp only [Option.some.injEq] at hk; subst hk
      simp [cacheView, hdb]
    | some ti =>
      refine ⟨?_, by simp [cacheView]⟩
      intro k' hk
      simp only [Option.some.injEq] at hk; subst hk
      simp [cacheView, hdb]

/-- The cached lookup always returns what an uncached `hash_get_mem` would. -/
theorem cache_transparent (db) (ks : List Key) (c : Cache) (hc : CacheInv db c) :
    (ks.foldl (fun (acc : Cache × List (Option TunInfo)) k =>
        let c' := cacheStep db acc.1 k; (c', acc.2 ++ [cacheView c'])) (c, [])).2
      = ks.map (fun k => (db k).map (fun ti => ⟨ti.sw, ti.up⟩)) := by
  suffices H : ∀ (c : Cache) (pre : List (Option TunInfo)), CacheInv db c →
      (ks.foldl (fun (acc : Cache × List (Option TunInfo)) k =>
        let c' := cacheStep db acc.1 k; (c', acc.2 ++ [cacheView c'])) (c, pre)).2
      = pre ++ ks.map (fun k => (db k).map (fun ti => ⟨ti.sw, ti.up⟩)) by
    simpa using H c [] hc
  induction ks with
  | nil => intro c pre _; simp
  | cons k ks ih =>
    intro c pre hc
    simp only [List.foldl_cons, List.map_cons]
    obtain ⟨hi, hv⟩ := cacheStep_inv db c k hc
    rw [ih _ _ hi, hv]; simp

/-- The all-ones initial `cached_key` never equals a real key: `is_ip6` is
    0 or 1 in every key built by etherip_mk_key4/6. -/
theorem sentinel_not_key (isIp6 : Bool) : (0xff : BitVec 8) ≠ (if isIp6 then 1 else 0) := by
  cases isIp6 <;> decide

end EtherIP