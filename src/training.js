// Veriark training content — two modules, served ONLY through authenticated endpoints:
//   • a client session (vsoc_client) → the CUSTOMER module only
//   • an analyst session (vsoc_session) → BOTH modules (analyst superset access)
// Content lives here (not in a public .html) so it is access-controlled at the API, not just the page.
//
// Block types the renderer understands: { p } paragraph · { list } bullets · { steps } numbered ·
// { callout, tone } highlighted (tone: key|info|warn) · { term, def } defined term.
// A section's `check` is a self-test (immediate feedback, learning reinforcement — NOT a proctored exam;
// the answer travels to the client, which is correct for a self-check. A graded assessment would move
// answer-checking server-side).

export const customerModule = {
  id: "customer",
  version: 1, // bump when content changes materially → a new version requires re-completion
  audience: "Veriark clients",
  title: "Getting the most from Veriark",
  subtitle: "How your managed security works, how to read what we do for you, and how to prove it for yourself.",
  estMinutes: 15,
  sections: [
    {
      id: "what-is-veriark",
      title: "What Veriark is",
      objective: "Understand what you're paying for — and what makes it different from a normal managed security service.",
      blocks: [
        { p: "Veriark is your managed security team. We watch your environment, and when something threatens it, we act to keep it available, confidential, and intact — then we hand you proof of exactly what happened and what we did." },
        { p: "The difference is the proof. A normal security provider asks you to trust them: they say they handled it, and you take their word. Veriark is built so you don't have to. Every consequential action we take is authorized under a policy, approved by a named human, and sealed into a tamper-evident record you can check yourself — even against us." },
        { callout: "The one idea to take from this whole course: with Veriark, you don't have to trust us — you can verify us. That safety net is always there; you never have to use it.", tone: "key" },
      ],
      check: {
        q: "What most distinguishes Veriark from a conventional managed security provider?",
        options: [
          "It is cheaper than the alternatives",
          "Every consequential action is governed and produces proof you can independently verify",
          "It uses more security tools than competitors",
          "It never requires any human involvement",
        ],
        answer: 1,
        explain: "The differentiator is governed, provable execution — not price, tool count, or full automation. You can verify what we did, independently.",
      },
    },
    {
      id: "security-program",
      title: "Your security program",
      objective: "Learn to read your program at a glance — the three things Veriark does for you, in one place.",
      blocks: [
        { p: "When you sign in to your portal, the home view is your security program: everything Veriark does for you, on one screen, over a single ledger of verifiable proof." },
        { p: "It is organized into three lanes:" },
        { list: [
          "Detect & respond — we find threats and contain them under governance. This is live today.",
          "Fix & remediate — managed vulnerability remediation with proof (find → fix → prove-gone). Connects to your program as it comes online.",
          "Certify & comply — CMMC / NIST 800-171 certification support. Connects as it comes online.",
        ] },
        { callout: "Lanes marked \"Connecting\" are honest about their state — they show no made-up numbers. When they're wired to your environment, real proof appears in the same ledger below them.", tone: "info" },
      ],
      tryIt: { label: "Open your security program", href: "/portal", note: "Sign in to your portal and look at the three lanes and the proof ledger." },
      check: {
        q: "A lane on your program shows \"Connecting\" with no statistics. What does that mean?",
        options: [
          "Veriark is hiding data from you",
          "That capability isn't yet wired to your environment, and we won't show invented numbers for it",
          "The service is broken",
          "You need to pay more to see it",
        ],
        answer: 1,
        explain: "\"Connecting\" is honest framing: the lane is defined but not yet fed live data, so we show no fabricated figures. Real proof appears once it's connected.",
      },
    },
    {
      id: "reading-an-incident",
      title: "Reading an incident",
      objective: "Understand what each part of an incident record tells you.",
      blocks: [
        { p: "Each incident Veriark handles for you appears in your portal with a plain-language summary, the affected asset, a severity, and a status." },
        { term: "Contained", def: "we took a governed action that stopped the threat from spreading — the asset is protected." },
        { term: "Blocked by policy", def: "an action was requested but your active policy did not permit it, so nothing ran. Safe by default." },
        { term: "In progress", def: "we've received or are working the incident; a human approval may still be pending before any action runs." },
        { p: "Every resolved incident carries a verifiable evidence report — the next section is about what that is and why it matters to your board or auditor." },
      ],
      tryIt: { label: "View your incidents", href: "/portal", note: "Open a resolved incident and find its \"View evidence report\" link." },
      check: {
        q: "An incident shows the status \"Blocked by policy.\" What happened?",
        options: [
          "Veriark tried to act but your policy didn't permit it, so nothing ran",
          "The threat succeeded",
          "Veriark ignored the incident",
          "Your account is suspended",
        ],
        answer: 0,
        explain: "Deny-by-default: if the active policy doesn't permit an action, it does not run. The incident is recorded with that honest outcome.",
      },
    },
    {
      id: "evidence-report",
      title: "The evidence report",
      objective: "Understand what a Veriark evidence report is and why it's acceptable to a board, auditor, or regulator.",
      blocks: [
        { p: "When we resolve an incident, we seal what happened into an evidence package: the alert, the policy decision, who approved it, the action taken, and the outcome — with a cryptographic fingerprint over all of it." },
        { term: "Integrity fingerprint (SHA-256)", def: "a unique code computed from the report's exact contents. Change one character and the code changes — so anyone can tell if a report was altered." },
        { term: "Ledger anchor", def: "that fingerprint is also written into an independent, append-only ledger, so the record can't be quietly rewritten after the fact." },
        { p: "The result is a record your auditor will accept because they don't have to trust Veriark's word — they can recompute the fingerprint and confirm it themselves. That's the thing a generic security provider usually cannot produce." },
      ],
      check: {
        q: "Why is a Veriark evidence report acceptable to an external auditor?",
        options: [
          "Because Veriark signs a legal statement",
          "Because it's printed on official letterhead",
          "Because the auditor can independently recompute its fingerprint and confirm it wasn't altered",
          "Because it's stored in the cloud",
        ],
        answer: 2,
        explain: "The report is self-verifying: the auditor recomputes the SHA-256 fingerprint and checks the ledger anchor — no trust in Veriark required.",
      },
    },
    {
      id: "verify-yourself",
      title: "Verify it yourself",
      objective: "Use the public verifier and understand the difference between integrity and authenticity.",
      blocks: [
        { p: "Veriark publishes a verifier anyone can use — no login, nothing trusts our server. It recomputes a report's fingerprint in your own browser and checks its signature against our published public keys." },
        { p: "Two distinct things get checked:" },
        { list: [
          "Integrity — has the content been changed? Edit any field and the fingerprint no longer matches.",
          "Authenticity — did this really come from Veriark? Even if you recompute a new fingerprint for edited content, you cannot forge Veriark's signature, so authenticity still fails.",
        ] },
        { callout: "This is why you never have to take our word for anything: the proof is checkable by a stranger, in their own browser, against us.", tone: "key" },
      ],
      tryIt: { label: "Open the verifier", href: "/verify", note: "Try the \"break-it\" panel: edit a field and watch integrity fail; recompute and watch authenticity still fail." },
      check: {
        q: "You edit a field in an evidence report and recompute its fingerprint so integrity passes again. Why does verification still fail?",
        options: [
          "It doesn't — recomputing makes it fully valid",
          "Authenticity fails: you can't forge Veriark's signature, so the report isn't provably from Veriark",
          "The server detects your IP address",
          "The ledger deletes the report",
        ],
        answer: 1,
        explain: "Integrity and authenticity are separate. Recomputing a hash can restore integrity for altered content, but the signature can't be forged — authenticity still fails.",
      },
    },
    {
      id: "posture-reports",
      title: "Your posture reports",
      objective: "Read the periodic report Veriark sends, and know it's sealed like everything else.",
      blocks: [
        { p: "On a schedule you set (for example weekly or monthly), Veriark generates a security posture report for your organization: what we handled, what we contained, how we tracked against your response-time commitments, and your overall governance posture." },
        { p: "Each report opens with a plain-language \"this period at a glance\" summary and is honest across good, bad, and quiet periods — it surfaces what's still open, not just wins." },
        { p: "Like evidence reports, each posture report is fingerprinted and sealed to the ledger, so the summary you show your board is itself verifiable." },
      ],
      tryIt: { label: "Find your posture reports", href: "/portal", note: "In your portal, open a posture report and note the \"sealed to ledger\" marker." },
      check: {
        q: "What makes a Veriark posture report trustworthy to present to your board?",
        options: [
          "It's a PDF",
          "It's fingerprinted and sealed to the ledger, so its contents are verifiable and tamper-evident",
          "It's emailed from a company address",
          "It has a lot of charts",
        ],
        answer: 1,
        explain: "The same integrity + anchor model applies: the report is verifiable and tamper-evident, so the summary itself can be trusted.",
      },
    },
    {
      id: "data-and-trust",
      title: "Your data and the trust floor",
      objective: "Know how Veriark handles your data and what we commit never to do.",
      blocks: [
        { p: "Your engagement spells out where your data lives (residency), how long we keep it (retention), and the scope of access you've granted. You can see these terms in your portal." },
        { p: "Veriark also publishes a trust floor — a plain list of what we will not do with your data and your environment. It's public and applies to every client." },
        { callout: "If a commitment matters for your compliance, it should be written in your engagement terms — not assumed. Ask your engagement lead.", tone: "info" },
      ],
      tryIt: { label: "Read the trust floor", href: "/trust", note: "Review the published commitments and what Veriark will never do." },
      check: {
        q: "Where should a data-handling commitment that matters for your compliance be captured?",
        options: [
          "In a verbal agreement",
          "In your written engagement terms (and reflected in the published trust floor)",
          "It's automatic, nothing needs writing",
          "In the incident reports",
        ],
        answer: 1,
        explain: "Honest framing: commitments that matter belong in the written engagement terms, not assumed. The trust floor publishes the baseline that applies to everyone.",
      },
    },
    {
      id: "getting-help",
      title: "Getting help",
      objective: "Know how to reach Veriark when you need something.",
      blocks: [
        { p: "If you have a question, a suspected incident, or need a change to your engagement, you have a direct path to Veriark support from inside the portal." },
        { p: "For anything urgent — a suspected active incident — use the incident fast-path and include what you saw, where, and when." },
      ],
      tryIt: { label: "Open support", href: "/support", note: "See your support contact and what to include when you reach out." },
      check: {
        q: "For a suspected active incident, what should you do?",
        options: [
          "Wait for the next scheduled report",
          "Use the incident fast-path and include what you saw, where, and when",
          "Post about it publicly",
          "Nothing — Veriark already knows everything instantly",
        ],
        answer: 1,
        explain: "Use the fast-path with concrete detail (what / where / when). It helps Veriark act faster.",
      },
    },
  ],
};

export const analystModule = {
  id: "analyst",
  version: 1, // bump when content changes materially → a new version requires re-completion
  audience: "Veriark engineers & analysts",
  title: "Operating the Veriark SOC",
  subtitle: "The governed-execution spine, how to run an incident to provable resolution, and the honesty discipline that is non-negotiable.",
  estMinutes: 30,
  sections: [
    {
      id: "governed-spine",
      title: "The governed-execution spine",
      objective: "Internalize the core invariant that makes Veriark Veriark. If you remember one thing, remember this.",
      blocks: [
        { p: "Every consequential action runs through the same spine, with no exceptions and no bypass:" },
        { steps: [
          "Authorize — Raptor governs the action under the client's active policy, deny-by-default and fail-closed (a governance error yields NO action).",
          "Human-gate — a qualified human approves, on the earned-autonomy ladder (by severity).",
          "Execute — a vendor-neutral sensor performs the containment.",
          "Evidence — the whole thing is sealed as a recomputable, hybrid-signed, ledger-anchored evidence package (anchor-or-refuse).",
        ] },
        { callout: "The load-bearing invariant: a consequential action NEVER runs until Raptor governs it AND a human approves — and the approval is anchored in the ledger BEFORE the asset is touched. So Veriark never takes an irreversible action it cannot prove it was allowed to take.", tone: "key" },
      ],
      check: {
        q: "At what point is an approval recorded relative to the containment action?",
        options: [
          "After the action succeeds",
          "Before the asset is touched — the approval is anchored first, or the action is refused",
          "It doesn't matter as long as both happen",
          "Only if the client asks for it",
        ],
        answer: 1,
        explain: "Anchor-before-containment: the approval is anchored FIRST. If it can't be anchored, the action is refused. This is why every action is provably authorized.",
      },
    },
    {
      id: "triage-queue",
      title: "The triage queue",
      objective: "Work the cross-client queue without starving anyone.",
      blocks: [
        { p: "The queue spans all your in-scope clients. It is ordered awaiting-approval-first so nothing needing a human waits behind routine items, and it is designed so no single client's volume starves another." },
        { p: "Incidents you're scoped to see are the only ones you see — per-analyst client scoping is enforced server-side on every view." },
      ],
      tryIt: { label: "Open the triage queue", href: "/app", note: "Sign in to the console and note how awaiting-approval incidents sort to the top." },
      check: {
        q: "How is the triage queue ordered?",
        options: [
          "Newest first, always",
          "Awaiting-approval first, so items needing a human don't wait behind routine ones",
          "Alphabetically by client",
          "Randomly, to be fair",
        ],
        answer: 1,
        explain: "Awaiting-approval-first with anti-starvation — human-blocking work surfaces first.",
      },
    },
    {
      id: "human-gate",
      title: "Approving a response (the human gate)",
      objective: "Understand the earned-autonomy ladder and your authority limits.",
      blocks: [
        { p: "Approval authority is tiered by severity — the earned-autonomy ladder (junior → senior → lead). You cannot approve an action above your rung; the system enforces it server-side." },
        { p: "When you approve, the approval is anchored in the ledger before any sensor acts. If anchoring fails, the action is refused — never silently run." },
        { callout: "Auto-execute is off: there is no path where a consequential action runs without a human approval at the right rung. An unknown or unsafe action is HELD, not guessed.", tone: "info" },
      ],
      check: {
        q: "You're a junior analyst and a critical-severity action needs approval above your rung. What happens?",
        options: [
          "You can approve it anyway in an emergency",
          "The system blocks your approval; it must be approved at the required rung",
          "It auto-approves after a timeout",
          "The action runs without approval",
        ],
        answer: 1,
        explain: "The ladder is enforced server-side. Authority above your rung is refused — escalate to the right rung.",
      },
    },
    {
      id: "separation-of-duties",
      title: "Separation of duties & QA",
      objective: "Know why the approver can't also QA their own work.",
      blocks: [
        { p: "Consequential work carries a QA sign-off, and the person who approved an action cannot be the one who QA-signs it. Separation of duties is enforced, not just encouraged." },
        { p: "This is a control your clients' auditors look for — and because it's enforced and audited, you can prove it held." },
      ],
      check: {
        q: "Can the analyst who approved a containment also provide its QA sign-off?",
        options: [
          "Yes, if they're senior enough",
          "No — separation of duties is enforced: approver ≠ QA",
          "Only on low-severity incidents",
          "Only if no one else is available",
        ],
        answer: 1,
        explain: "Approver ≠ QA, enforced. That separation is exactly what auditors expect, and it's provable here.",
      },
    },
    {
      id: "evidence-ledger",
      title: "Evidence & the ledger",
      objective: "Understand what makes an evidence package trustworthy — and what 'anchored' really guarantees.",
      blocks: [
        { p: "An evidence package is a canonical, recomputable SHA-256 over the incident's full custody record, hybrid-signed with classical Ed25519 + post-quantum ML-DSA-65, and anchored into Raptor's append-only ledger." },
        { term: "anchor-or-refuse", def: "we only mark evidence anchored:true when the ledger returns a real success acknowledgment. It is never set optimistically — so anchored:true is never a false positive." },
        { p: "A tamper breaks recompute: change any stored content and the fingerprint no longer matches. The audit chain proves recorded entries are untampered — but remember what it cannot do: it cannot invent an entry that was never made. Be precise about that with clients." },
      ],
      check: {
        q: "What does anchored:true guarantee?",
        options: [
          "The action was successful",
          "The ledger returned a real success acknowledgment for this evidence — it's never set optimistically",
          "A human read the report",
          "The client was notified",
        ],
        answer: 1,
        explain: "anchor-or-refuse: anchored:true requires a genuine ledger ack, so it's never a false positive.",
      },
    },
    {
      id: "playbooks",
      title: "Governed playbooks (SOAR)",
      objective: "Run a multi-step response where every consequential step is independently governed.",
      blocks: [
        { p: "A playbook is a versioned, codified response sequence. It is not a bulk 'run everything' button: each consequential step is independently authorized → human-gated → executed → evidence-anchored, the same spine as a single action." },
        { p: "Auto-safe steps can run automatically but are still evidenced. A denied or failed step is surfaced honestly; the run doesn't pretend a step happened that didn't." },
      ],
      tryIt: { label: "Review playbooks in the console", href: "/app", note: "Open a playbook run and watch each step carry its own authorization + evidence." },
      check: {
        q: "In a governed playbook, how is each consequential step handled?",
        options: [
          "The whole playbook is approved once, then all steps run freely",
          "Each consequential step is independently authorized, gated, executed, and anchored",
          "Steps run with no governance for speed",
          "Only the first step is governed",
        ],
        answer: 1,
        explain: "Every consequential step runs the full spine independently — no blanket approval bypasses per-step governance.",
      },
    },
    {
      id: "ai-investigator",
      title: "The AI Investigator",
      objective: "Use the AI analyst correctly — and understand the one thing it structurally cannot do.",
      blocks: [
        { p: "The Investigator is an AI that triages an incident under the full governance spine: its reasoning is itself authorized, it uses only READ-ONLY tools within a bounded budget, and its entire reasoning is sealed as a recomputable, signed evidence package." },
        { callout: "The load-bearing invariant: the Investigator has no sensor and no action path. It CANNOT act. Its output is a recommendation that pre-fills the human gate — you still decide. Human sovereignty is structural, not a setting.", tone: "key" },
        { p: "Treat its verdict as a well-evidenced recommendation, not a decision. The worst case of a prompt-injection or a bad read is a misleading recommendation that you review — never an unauthorized action." },
      ],
      check: {
        q: "What is the AI Investigator structurally incapable of doing?",
        options: [
          "Reading incident data",
          "Taking any action on an asset — it has no sensor and no action path",
          "Producing a recommendation",
          "Being wrong",
        ],
        answer: 1,
        explain: "It can read and recommend, but it cannot act. Its recommendation pre-fills the human gate; the human decides.",
      },
    },
    {
      id: "itdr",
      title: "Identity threat detection & response (ITDR)",
      objective: "Work the identity plane and its governed response.",
      blocks: [
        { p: "Detections are tagged by plane (identity / network / data) and mapped to a MITRE ATT&CK technique. The identity lens groups identity-plane incidents by subject (an account or a credential source) into ranked per-identity risk." },
        { p: "Identity response — the account_compromise playbook (disable → revoke sessions → force reset → re-MFA → notify) — runs the same gated, anchored, signed spine as any other action." },
        { callout: "Honesty discipline: our detections are deterministic threshold correlation, not behavioral ML / UEBA. Never describe them as behavioral. Say what they are.", tone: "warn" },
      ],
      check: {
        q: "How should you describe Veriark's identity detections to a client?",
        options: [
          "As AI behavioral analytics / UEBA",
          "As deterministic threshold correlation, MITRE-mapped — not behavioral ML",
          "As machine-learning anomaly detection",
          "However sounds most impressive",
        ],
        answer: 1,
        explain: "Honest framing is non-negotiable: they're deterministic, MITRE-mapped correlations. Never relabel them as behavioral ML.",
      },
    },
    {
      id: "ctem",
      title: "Exposure management (CTEM / ASM)",
      objective: "Prioritize exposures transparently and know the consume-not-scan boundary.",
      blocks: [
        { p: "Veriark consumes a client's scanner output — it does not run a scanner. Exposures are prioritized transparently: exploitability (CISA KEV > FIRST EPSS > CVSS) × asset criticality × an active-threat boost." },
        { p: "The governed-native edge: an exposure on an asset that is ALSO the target of a live incident floats to the top — the running SOC informs prioritization. Every score shows its 'why'." },
        { callout: "Honesty discipline: 'validation' here means live-incident correlation, NOT penetration testing or breach-and-attack simulation. Don't claim we test exploitability.", tone: "warn" },
      ],
      check: {
        q: "What pushes an exposure to the top of the priority list in Veriark's model?",
        options: [
          "Whichever CVE is newest",
          "An exposure on an asset that is also the target of a live incident (active-threat boost)",
          "Alphabetical order",
          "The client's preference",
        ],
        answer: 1,
        explain: "The active-threat boost: exposures on assets under live attack float to #1. The SOC's own incidents inform prioritization — transparently.",
      },
    },
    {
      id: "onboarding-rbac",
      title: "Client onboarding & RBAC",
      objective: "Bring a client online and understand role scoping.",
      blocks: [
        { p: "Onboarding is a lead-only wizard: create the tenant → reveal the ingest token once → set engagement terms → create the client login → send a test alert to confirm go-live." },
        { p: "Roles are a ladder — viewer (read-only) < junior < senior < lead — plus per-client analyst scoping. A viewer is blocked from every mutation. Everything consequential is audited." },
        { callout: "The ingest token is revealed once. Capture it then; it isn't shown again.", tone: "info" },
      ],
      check: {
        q: "What can a 'viewer' role do?",
        options: [
          "Approve containments",
          "Read only — every mutating action is blocked for a viewer",
          "QA-sign incidents",
          "Onboard new clients",
        ],
        answer: 1,
        explain: "Viewer is read-only, enforced server-side on every non-GET. It's the least-privilege rung.",
      },
    },
    {
      id: "audit-immutability",
      title: "Audit & immutability",
      objective: "Know what the audit trail proves — and state it precisely.",
      blocks: [
        { p: "Every consequential action is logged and hash-chained, with the chain head sealed to Raptor's independent ledger. Append-only tables (case notes, investigations, access log) are tamper-evident by recompute AND tamper-proof at the database role level in production." },
        { callout: "State it precisely to clients: the chain proves that recorded entries are untampered. It cannot prove that an entry was never omitted. Claim the first; never overclaim the second.", tone: "warn" },
      ],
      check: {
        q: "What can the audit hash-chain prove?",
        options: [
          "That no action was ever omitted from the log",
          "That the entries which ARE recorded have not been tampered with",
          "That every analyst was honest",
          "Nothing useful",
        ],
        answer: 1,
        explain: "It proves recorded entries are untampered. It cannot prove a non-omission — be precise about that distinction with clients.",
      },
    },
    {
      id: "honesty-discipline",
      title: "The honesty discipline",
      objective: "Internalize the non-negotiable of how Veriark communicates — it's the brand and the moat.",
      blocks: [
        { p: "Veriark's entire value is that our claims are true and checkable. The fastest way to destroy that is to overclaim. So:" },
        { list: [
          "Label simulated/mock surfaces as simulated — never imply a live tool is connected when it isn't.",
          "Show 'not sealed' honestly when there's no live ledger — don't fake an anchor.",
          "Say deterministic when it's deterministic; never relabel it as behavioral ML/AI.",
          "Call 'validation' live-incident correlation, not penetration testing.",
          "Claim the audit chain proves untampered-entries, not non-omission.",
        ] },
        { callout: "If you ever feel the pull to make something sound more finished, certain, or advanced than it is — that pull is the thing to resist. Honest-and-provable beats impressive-and-assumed, every time.", tone: "key" },
      ],
      check: {
        q: "A client asks if a not-yet-connected response tool is 'live.' What do you say?",
        options: [
          "Say it's live to keep them confident",
          "Tell them honestly it's a defined, not-yet-connected seam — simulated until their tool is wired",
          "Avoid the question",
          "Say it's 'basically live'",
        ],
        answer: 1,
        explain: "Honest framing is the moat. Simulated means simulated. Overclaiming destroys the one thing Veriark sells: verifiable truth.",
      },
    },
  ],
};

export const MODULES = { customer: customerModule, analyst: analystModule };
