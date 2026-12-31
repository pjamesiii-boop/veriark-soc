# IP Package Tracker — Veriark SOC

**Source of truth for Veriark SOC's external legal/IP state.** As-of 2026-12-31, HEAD `cfb1ca1`. Maintained per gauntlet Area 14.

## Differentiating, protectable asset

| Asset | Owner | Protection posture | Notes |
|---|---|---|---|
| Governed-execution + provable-evidence doctrine (authorize → gate → anchor-or-refuse → recomputable+signed evidence) | **Raptor platform** (consumed by Veriark over HTTP) | Trade practice / know-how; the receipt primitive itself is a 2026 commodity ([[crypto_receipt_commoditized]]) | The moat is governance + service, **not** the receipt. Not patented; no filing claimed. |
| Veriark governed-native MSSP positioning (the SOC where every response is governed + provable + AI-under-the-gate) | Veriark | Brand + execution; no registration | Positioning/wedge, honestly framed as copyable, not a moat. |
| Live-incident-correlated CTEM prioritization (exposure risk informed by the running SOC's open incidents) | Veriark | Know-how; novel integration, not filed | Candidate differentiator; disclosed in product behavior, not in method detail. |

## Third-party code / assets inventory (shipped in-app)

| Item | License | Status |
|---|---|---|
| `pg` ^8.13.0 (only runtime dependency) | MIT (PostgreSQL client) | ✅ permissive, in-prod |
| Node.js stdlib (`node:crypto`, `node:http`, `node:dns`, `node:net`) | Node (MIT-style) | ✅ |
| `public/assets/` — favicon + 2 Veriark logos (own PNGs) | Veriark-owned | ✅ no third-party marks |
| Fonts | None bundled — system-font stack only | ✅ no font licensing exposure |
| External CDN / web fonts / third-party scripts | **None** | ✅ zero runtime third-party surface |

## Public IP claims audit

- **No `®`, `™`, "patented", "patent pending", or "trademark" claim** appears on any public surface or doc (grep-verified). The only token is an **explicit disavowal** in the trust floor: *"We do not call our forensic work 'court-admissible'."*
- **No irreversible method disclosure** foreclosing a future filing: the cryptographic methods named on `/trust` (hybrid Ed25519+ML-DSA signing, anchor-or-refuse) are standard/commodity and already public; no novel Veriark method is disclosed in filing-foreclosing detail.

## Open items

- If the live-incident-correlated CTEM prioritization or any governed-native method is to be protected, assess patentability **before** further public disclosure (none is foreclosed yet).
- Register the Veriark word/logo mark if brand protection is desired (currently unregistered — acceptable at this stage).

## Hard-failure check (Area 14)

- Third-party IP without license: **none** (only `pg`, MIT). ✅
- False public IP claim: **none** (only a disavowal). ✅
- Irreversible forfeiture of a patentable asset by premature disclosure: **none identified**. ✅
