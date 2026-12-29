// The PUBLISHED TRUST FLOOR — a versioned, client-visible statement of what Veriark guarantees, where
// the human-gates are, how your data is handled, and the claims Veriark REFUSES to make. "Honesty is
// part of the trust floor, not a disclaimer beneath it" (Services deck slide 10). This is a built,
// served artifact — not a sales promise — surfaced on the public /trust page and in the client portal.

export const TRUST_FLOOR = {
  version: "2026.1",
  updated: "2026-12-29",

  guarantees: [
    "Every consequential action is held for a human and recorded in Raptor's append-only ledger BEFORE it runs.",
    "Every resolved incident produces a reproducible, chain-of-custody evidence package with a recomputable integrity hash.",
    "Authority is role-gated: a junior analyst cannot authorize a critical containment, and a different lead signs off the work product (separation of duties).",
    "Your evidence reports are tamper-evident — their digest is anchored in an append-only ledger.",
  ],

  humanGates: [
    "No containment runs without an authorized analyst's approval.",
    "The approval is anchored BEFORE the action executes — never after.",
    "A lead (Head of Delivery) reviews and signs off every work product before it is final.",
    "Declining is first-class: when a human declines an action, that decision is recorded too.",
  ],

  dataHandling: [
    "A data-processing agreement on every engagement: data residency, access scope, and retention agreed in writing before work starts.",
    "Least-privilege access, logged — analysts touch only what the scope grants, and every access is recorded and reviewable.",
    "Ghana Data Protection Act (Act 843) handling is written into the client and intra-group contracts where it applies.",
    "Your data is retained only for the contracted window, then purged — enforced automatically, not promised.",
  ],

  willNotDo: [
    "We do not guarantee security outcomes we cannot control.",
    'We do not call our forensic work "court-admissible" — we make it defensible and let the court decide.',
    "We do not overstate certainty: we range what is uncertain and mark what is unconfirmed.",
    "We do not act on a consequential decision without a human — and we do not hide when a human declined.",
  ],

  note: "Honesty is part of the trust floor, not a disclaimer beneath it.",
};
