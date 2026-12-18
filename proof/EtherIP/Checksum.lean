/-
  EtherIP.Checksum: the Internet checksum (RFC 791 / RFC 1071) as computed by
  `ip4_header_checksum` (sum of the 16 bit words with the checksum field
  skipped, end-around carry fold, one's complement).
-/
import EtherIP.Basic

namespace EtherIP

/-- End-around-carry fold of a natural number sum to 16 bits. -/
def fold16 (n : Nat) : Nat :=
  if h : n < 65536 then n else fold16 (n % 65536 + n / 65536)
termination_by n
decreasing_by omega

theorem fold16_lt (n : Nat) : fold16 n < 65536 := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    unfold fold16; split
    · assumption
    · exact ih _ (by omega)

theorem fold16_mod (n : Nat) : fold16 n % 65535 = n % 65535 := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    unfold fold16; split
    · rfl
    · rw [ih _ (by omega)]; omega

theorem fold16_pos (n : Nat) (h : 0 < n) : 0 < fold16 n := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    unfold fold16; split
    · assumption
    · exact ih _ (by omega) (by omega)

/-- 16 bit words of a byte string, in network order (even length assumed). -/
def words : List Byte → List Nat
  | a :: b :: rest => rd16 a b :: words rest
  | _ => []

/-- `~fold (sum)` : the value written into the checksum field. -/
def csum (ws : List Nat) : Nat := 65535 - fold16 ws.sum

/-- Receiver check (RFC 1071): the folded sum over all words, checksum
    included, is all ones. -/
def csumOk (ws : List Nat) : Prop := fold16 ws.sum = 65535

/-- Core property: putting `csum` of the other words anywhere in the word
    list makes the receiver's check succeed. -/
theorem csumOk_insert (pre post : List Nat) :
    csumOk (pre ++ csum (pre ++ post) :: post) := by
  unfold csumOk csum
  have hs : (pre ++ (65535 - fold16 (pre ++ post).sum) :: post).sum
      = (pre ++ post).sum + (65535 - fold16 (pre ++ post).sum) := by
    simp [List.sum_append, List.sum_cons]; omega
  rw [hs]
  generalize (pre ++ post).sum = S
  have hlt := fold16_lt S
  have hmod := fold16_mod S
  have hm2 := fold16_mod (S + (65535 - fold16 S))
  have hlt2 := fold16_lt (S + (65535 - fold16 S))
  have hpos := fold16_pos (S + (65535 - fold16 S))
  by_cases h0 : S = 0
  · subst h0
    have e0 : fold16 0 = 0 := by unfold fold16; simp
    have e1 : fold16 65535 = 65535 := by unfold fold16; simp
    simp [e0, e1]
  · have := fold16_pos S (by omega)
    have := hpos (by omega)
    omega

theorem words_append_even : ∀ (a b : List Byte), a.length % 2 = 0 →
    words (a ++ b) = words a ++ words b
  | [], b, _ => by simp [words]
  | [_], _, h => by simp at h
  | x :: y :: rest, b, h => by
    simp only [List.cons_append, words, List.cons.injEq, true_and]
    exact words_append_even rest b (by simp at h; omega)

theorem words_be16 (n : Nat) : words (be16 n) = [n % 65536] := by
  simp only [be16, words]; congr 1; exact rd16_be16 n

end EtherIP
