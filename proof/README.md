# EtherIP (RFC 3378) formal model of as38656/vpp-etherip

Target: https://github.com/as38656/vpp-etherip commit c49b740 (`etherip/`),
checked against RFC 3378 and the VPP code it relies on (as38656/vpp `main`).
Lean 4.37.1, core only (no Mathlib). In this directory: build `lake build`;
axioms `lake env lean Axioms.lean`.

| File | Content |
|---|---|
| EtherIP/Basic.lean | bytes, big-endian fields, host byte order (`htons`/stores/loads on LE and BE hosts) |
| EtherIP/Header.lean | RFC 3378 §2 Fig. 2 bit layout; sender writes 0x30 0x00; receiver check ⇔ version 3 ∧ reserved 0 |
| EtherIP/Checksum.lean | RFC 1071 one's complement checksum: a computed checksum always verifies |
| EtherIP/Encap.lean | `etherip_build_rewrite` + `etherip4_fixup`/`etherip6_fixup`: protocol 97, layout, DSCP/ECN/flow label, DF/ID, lengths, hop limit |
| EtherIP/Decap.lean | `etherip_input` (node.c): check order, MUST-discard soundness, exact extraction for unchained buffers, the tunnel cache adds nothing |
| EtherIP/RoundTrip.lean | encap → peer decap returns the original frame (IPv4 and IPv6, any mix of host byte orders) |
| EtherIP/Findings.lean | counterexamples for the defects + model of the fix, proved correct |

Trust base: the model of the C code (written by hand from the source), the
VPP behaviour assumed (ip4-input does not trim, ip6-rewrite decrements
the hop limit of packets that are not locally originated, adj-l2-midchain
checks the MTU), and the `bv_decide` SAT certificates (axioms `*._native.bv_decide.*`).

Fixes for the two defects in `Findings.lean`: chained buffer trailer (rx),
outer length wrap (tx). `rxFixed_exact` proves the model of the rx fix.
