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

// Veriark SOC new-analyst onboarding — built to train the college-grad hires Veriark brings on so they
// can operate THIS SOC. Veriark-centered and onboarding-pitched (assumes no prior SOC experience), it is
// the on-ramp to the analyst reference module. STAFF content: served to authenticated analyst logins
// (a new hire starts at viewer/junior), NOT public — so it adds no served audience.
export const gradStudentModule = {
  id: "grad",
  version: 1,
  audience: "New Veriark analysts · college-grad onboarding",
  title: "Veriark SOC — New-Analyst Onboarding",
  subtitle: "Your first week at the Veriark SOC: what we do, why we do it the way we do, and how you'll run an incident to a provable resolution. Start here — the \"Operating the Veriark SOC\" module is your ongoing reference once you've finished.",
  estMinutes: 45,
  sections: [
    {
      id: "welcome",
      title: "Welcome to the Veriark SOC",
      objective: "Understand what you've joined and what makes Veriark different from where most security careers start.",
      blocks: [
        { p: "Welcome. You're joining the team that runs Veriark's managed security operations center (SOC) — the people who watch clients' environments, respond when something threatens them, and hand the client proof of exactly what happened and what we did. This module assumes you're new to SOC work; it will get you to the point where the \"Operating the Veriark SOC\" reference module makes sense, and where you can shadow a senior analyst with your footing." },
        { p: "Most SOCs produce an assurance: \"we handled it, trust us.\" Veriark is built differently — every consequential action we take is governed (authorized under the client's policy), human-gated (a qualified person approves it), and provable (sealed as tamper-evident evidence the client can verify themselves). That difference is not a feature; it is the whole job. Learn to think in terms of proof, and the rest of your role follows." },
        { callout: "The one idea to carry through your whole time here: at Veriark, an action we can't prove we were authorized to take — and prove we took correctly — is a liability, not a win. We don't ask clients to trust us; we let them verify us.", tone: "key" },
      ],
      check: {
        q: "What most distinguishes the Veriark SOC from a conventional one?",
        options: [
          "We respond faster than anyone",
          "Every consequential action is governed, human-gated, and produces proof the client can independently verify",
          "We use more tools",
          "We never involve humans",
        ],
        answer: 1,
        explain: "Governed + human-gated + provable is the core of the job here — not speed, tool count, or full automation.",
      },
    },
    {
      id: "cia-in-operations",
      title: "What you're protecting: the CIA triad, operationally",
      objective: "Ground the classic triad as the commitments you'll be upholding for real client systems.",
      blocks: [
        { p: "You'll have seen confidentiality, integrity, and availability (the CIA triad) in school as the three properties security protects. On the job they become promises we keep to a specific client and must be able to evidence:" },
        { list: [
          "Availability — the client's system stays up and usable. A containment that takes the business offline can violate the very thing we were protecting — which is exactly why Veriark makes that trade-off an authorized, recorded decision, never a reflex.",
          "Confidentiality — client data is seen only by those entitled to it. This shapes what we collect, how long we keep it (retention), and who can see it (your per-client scoping, least privilege).",
          "Integrity — data and systems aren't altered without authorization. Note the twist that defines Veriark: the EVIDENCE we produce about our own work must itself have integrity, or it proves nothing.",
        ] },
        { callout: "At Veriark we treat our own records as integrity-critical assets. If our proof could be quietly edited after the fact, it wouldn't be proof — so we make it tamper-evident. You'll see how in the evidence section.", tone: "info" },
      ],
      check: {
        q: "Why does Veriark treat its OWN records as integrity-critical?",
        options: [
          "Because integrity is the most important leg of the triad",
          "Because the evidence we produce about our work must itself be tamper-evident, or it proves nothing",
          "Because we run integrity checks in a loop",
          "For marketing",
        ],
        answer: 1,
        explain: "Editable proof is not proof. Our evidence must have integrity, so the integrity commitment applies to our own records, not just client systems.",
      },
    },
    {
      id: "governed-spine",
      title: "The governed-execution spine",
      objective: "Learn the four-step backbone that every consequential action at Veriark runs through. This is the center of your job.",
      blocks: [
        { p: "Everything you'll do in response runs through one spine, with no exceptions and no bypass:" },
        { steps: [
          "Authorize — the action is governed under the client's active policy, deny-by-default and fail-closed (if authorization errors, NO action runs).",
          "Human-gate — a qualified human (at first, someone senior to you) approves, on the earned-autonomy ladder.",
          "Execute — a vendor-neutral sensor performs the containment.",
          "Evidence — the whole thing is sealed as a recomputable, signed, ledger-anchored evidence package.",
        ] },
        { callout: "The load-bearing rule, memorize it: a consequential action NEVER runs until it's governed AND a human approves — and the approval is anchored BEFORE the asset is touched. So Veriark never takes an irreversible action it can't prove it was allowed to take.", tone: "key" },
      ],
      check: {
        q: "At Veriark, when is an approval recorded relative to the containment action?",
        options: [
          "After the action succeeds",
          "Before the asset is touched — anchored first, or the action is refused",
          "Whenever is convenient",
          "Only if the client asks",
        ],
        answer: 1,
        explain: "Anchor-before-containment: the approval is anchored first; if it can't be, the action is refused. That's what makes every action provably authorized.",
      },
    },
    {
      id: "deny-by-default",
      title: "Deny-by-default and fail-closed",
      objective: "Understand Veriark's authorization posture — and why it's the opposite of most tooling.",
      blocks: [
        { p: "Most security tools are permissive: they detect, they alert, and then a human or a script does whatever they decide. Veriark inverts that. Before any consequential action runs it must be explicitly authorized against the client's policy, and if the policy doesn't clearly permit it, the default is to refuse. That's deny-by-default." },
        { term: "Fail-closed", def: "if the governance check itself errors or is unreachable, the action does NOT run. Our failure mode is safety, not action. (The opposite, fail-open, lets an error through — convenient and dangerous; we don't do it.)" },
        { p: "This is the same idea as default-deny firewall rules and Zero Trust (NIST SP 800-207): never implicitly trust, verify every consequential request against policy. For you, it means an unknown or unpermitted action is HELD for a human, never guessed or auto-run." },
        { callout: "Practical takeaway for your shifts: if you're ever unsure whether an action is allowed, the system is designed to hold it — and so should you. \"Hold and escalate\" is always safe; guessing is not.", tone: "info" },
      ],
      refs: [
        { label: "NIST SP 800-207 — Zero Trust Architecture", href: "https://csrc.nist.gov/pubs/sp/800/207/final" },
      ],
      check: {
        q: "A governance check is unreachable when an action is requested. What happens at Veriark?",
        options: [
          "It runs anyway so the operator isn't blocked",
          "It does NOT run — fail-closed means safety is the default when authorization can't be confirmed",
          "It runs with fewer privileges",
          "A random policy is applied",
        ],
        answer: 1,
        explain: "Fail-closed: an authorization failure blocks the action. Positive, confirmed authorization is required before anything consequential runs.",
      },
    },
    {
      id: "human-gate-ladder",
      title: "The human gate, the ladder, and where you start",
      objective: "See how approval authority works and where you fit as a new analyst.",
      blocks: [
        { p: "Governance decides whether an action is PERMITTED; a human decides whether it SHOULD run. Keeping a qualified human in the loop on consequential actions is both our core safety control and, under rules like the EU AI Act (Article 14), a legal requirement for high-risk AI systems as that Act defines them." },
        { p: "Authority is tiered by an earned-autonomy ladder — viewer, junior, senior, lead. More severe or irreversible actions require a more senior approver, and the system enforces it: you cannot approve above your rung. As a new hire you'll start low (often viewer or junior), read and learn, and earn autonomy as you demonstrate judgment. That's by design, not a lack of trust." },
        { term: "Separation of duties", def: "the person who approves an action is not the one who QA-signs it. Veriark enforces approver ≠ QA — a control your clients' auditors specifically look for, because it resists both honest mistakes and insider abuse." },
        { callout: "The human gate only means something if it's consequential — if the approver could genuinely say no and it would stop. A rubber-stamp is theater, not oversight. Take your approvals seriously when you earn them.", tone: "key" },
      ],
      check: {
        q: "You're a new junior analyst and a critical-severity action needs approval above your rung. What happens?",
        options: [
          "You approve it anyway in an emergency",
          "The system blocks you; it must be approved at the required rung — you escalate",
          "It auto-approves after a timeout",
          "It runs without approval",
        ],
        answer: 1,
        explain: "The ladder is enforced. Authority above your rung is refused — the right move is to escalate to someone who holds it.",
      },
    },
    {
      id: "triage-queue",
      title: "The triage queue: how work reaches you",
      objective: "Learn how incidents flow to you and how the queue is ordered.",
      blocks: [
        { p: "Incidents across all the clients you're scoped to appear in one triage queue. It's ordered awaiting-approval-first, so anything needing a human decision surfaces above routine items, and it's built so no single noisy client starves the others." },
        { p: "You'll only ever see incidents for clients you're scoped to — per-analyst client scoping is enforced on the server for every view, so you can't accidentally look at a client that isn't yours. As a new hire your scope may be small while you ramp." },
        { callout: "Your daily rhythm starts here: work the top of the queue (what needs a human), understand each incident via its enrichment and the events that triggered it, and either handle it at your level or escalate. You'll practice this shadowing a senior analyst first.", tone: "info" },
      ],
      check: {
        q: "How is the Veriark triage queue ordered?",
        options: [
          "Strictly newest-first",
          "Awaiting-approval first, so human-blocking work surfaces above routine items (with anti-starvation across clients)",
          "By client name",
          "Randomly",
        ],
        answer: 1,
        explain: "Awaiting-approval-first with anti-starvation — the work that needs a person rises to the top.",
      },
    },
    {
      id: "detection",
      title: "How Veriark detects — and how we describe it honestly",
      objective: "Understand Veriark's detection approach and the honesty standard around it.",
      blocks: [
        { p: "Detections come in two broad families. Deterministic / threshold rules fire when a defined condition is met (e.g. N failed logins from one source in M minutes). Behavioral / machine-learning (UEBA) approaches baseline \"normal\" and flag anomalies. Each trades off: deterministic rules are transparent but miss what a threshold can't express; behavioral models catch the unexpected but are opaque and noisy." },
        { p: "Veriark's detection engine is deterministic correlation, and every detection is tagged to a MITRE ATT&CK technique (a shared public vocabulary — e.g. T1110 brute force). Here is the standard you must hold: we call it what it is. We never describe our deterministic rules as \"AI behavioral analytics\" to sound more advanced. Mislabeling your detection method is overclaiming, and it destroys client trust the moment it's discovered." },
        { term: "MITRE ATT&CK", def: "a curated, public knowledge base of adversary tactics and techniques, each with an ID. Mapping a detection to a technique means we describe threats in a shared language instead of ad hoc." },
      ],
      refs: [
        { label: "MITRE ATT&CK", href: "https://attack.mitre.org/" },
      ],
      check: {
        q: "A teammate calls Veriark's failed-login threshold rule \"AI behavioral analytics\" to impress a client. What's wrong?",
        options: [
          "Nothing — it sounds good",
          "It's overclaiming: our rules are deterministic, MITRE-mapped — calling them behavioral ML is dishonest and risks trust",
          "Threshold rules don't work",
          "Behavioral analytics is always better",
        ],
        answer: 1,
        explain: "We say what it is: deterministic, MITRE-mapped. Relabeling it as behavioral ML is overclaiming — against Veriark's honesty standard.",
      },
    },
    {
      id: "itdr",
      title: "The identity plane (ITDR)",
      objective: "Understand why identity is the front line and how Veriark defends it.",
      blocks: [
        { p: "As clients moved to cloud and SaaS, the network perimeter dissolved and identity became the control plane — and the primary target. Credential theft, session hijacking, and abuse of legitimate access drive a large share of breaches. For you, \"is this the real user?\" is now as important as \"is this traffic malicious?\" — and harder, because the attacker often holds valid credentials." },
        { p: "Veriark treats identity as a first-class detection domain: incidents are tagged by plane (identity / network / data), grouped per account or credential source, and mapped to techniques like MFA push-bombing (T1621) and privilege escalation / account manipulation (T1098). Identity response — the account_compromise playbook (disable → revoke sessions → force reset → re-MFA → notify) — runs the same governed, gated, anchored spine as any other action." },
        { callout: "Honesty standard again: our identity detection is deterministic correlation, not behavioral UEBA. Describe it accurately to clients — never inflate it.", tone: "info" },
      ],
      check: {
        q: "Why is identity the primary attack surface today?",
        options: [
          "Passwords got longer",
          "With the perimeter dissolved by cloud/SaaS, identity is the control plane — so it's where attackers concentrate, often with valid stolen credentials",
          "Attackers stopped using malware",
          "Firewalls were abolished",
        ],
        answer: 1,
        explain: "Identity is the control plane now, so it's the target — frequently via valid credentials, which is what makes it hard.",
      },
    },
    {
      id: "ctem",
      title: "Exposure management: prioritizing by real risk",
      objective: "Learn how Veriark ranks vulnerabilities — by risk, not raw severity.",
      blocks: [
        { p: "Clients have more known weaknesses than anyone can fix at once, so prioritization is the whole game. Veriark consumes a client's scanner output (we don't run the scanner) and ranks exposures by actual risk, combining several signals rather than trusting one score:" },
        { list: [
          "CISA KEV (Known Exploited Vulnerabilities) — is it being exploited in the wild right now? This dominates.",
          "FIRST EPSS — the statistical probability it'll be exploited soon.",
          "CVSS — intrinsic technical severity. Useful, but severity is not the same as risk.",
          "Asset criticality — a critical flaw on a test box matters less than a medium flaw on a crown-jewel system.",
          "Active-threat context — the Veriark differentiator: an exposure on an asset that is ALSO the target of a live incident floats to the top. The running SOC informs prioritization.",
        ] },
        { callout: "The beginner mistake to avoid: sorting by CVSS alone. A 9.8 nobody is exploiting on a low-value box can matter less than a 6.5 under active attack on a critical one. Every Veriark score shows its \"why.\"", tone: "key" },
      ],
      refs: [
        { label: "CISA Known Exploited Vulnerabilities Catalog", href: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
        { label: "FIRST EPSS", href: "https://www.first.org/epss/" },
      ],
      check: {
        q: "Which signal should most dominate exposure prioritization at Veriark?",
        options: [
          "Raw CVSS base score",
          "Active exploitation (e.g. CISA KEV), weighed with asset criticality and live-incident context",
          "Alphabetical CVE order",
          "The vulnerability's age",
        ],
        answer: 1,
        explain: "KEV / active exploitation × asset criticality × live-incident context beats raw CVSS. Severity ≠ risk.",
      },
    },
    {
      id: "evidence",
      title: "Evidence & the ledger — and verify one yourself",
      objective: "Master the building blocks of Veriark's proof, and try the verifier a client would use.",
      blocks: [
        { p: "Turning \"we did X\" into evidence a client's auditor will accept uses three primitives people often conflate. Learn the difference — it's central to what we sell:" },
        { term: "Hash (integrity)", def: "a digest (SHA-256) over the record's content. Change the content and the hash changes, so anyone can detect tampering by recomputing it. A hash alone says nothing about WHO produced it." },
        { term: "Signature (authenticity)", def: "we sign the hash with a private key; anyone verifies it with our public key. This proves WHO produced it and that it's unaltered, and can't be forged without the private key. Veriark signs with a hybrid classical + post-quantum scheme (Ed25519 + ML-DSA, FIPS 204)." },
        { term: "Ledger anchor (custody over time)", def: "the hash is written into an append-only ledger so history can't be quietly rewritten later. We only mark evidence anchored when the ledger confirms it — never optimistically." },
        { callout: "The distinction clients (and you) must get right: INTEGRITY asks \"was this changed?\"; AUTHENTICITY asks \"who made this?\" Recompute a hash after editing and integrity passes again — but the signature still won't verify, so authenticity fails. That's why forgery doesn't work.", tone: "key" },
      ],
      tryIt: { label: "Verify a real Veriark record", href: "/verify", note: "Do it now: open the public verifier a client uses, edit a field and watch integrity fail — then recompute the hash and watch authenticity still fail. You can't forge the signature. This is the product in your hands." },
      refs: [
        { label: "RFC 8032 — Ed25519 signatures", href: "https://www.rfc-editor.org/rfc/rfc8032" },
        { label: "NIST FIPS 204 — ML-DSA (post-quantum)", href: "https://csrc.nist.gov/pubs/fips/204/final" },
      ],
      check: {
        q: "Someone edits a Veriark record and recomputes its hash so integrity passes. Why does verification still fail?",
        options: [
          "It doesn't — recomputing makes it valid",
          "Authenticity fails: the signature can't be forged without our private key, so it no longer matches",
          "The hash algorithm resets",
          "The file size changes",
        ],
        answer: 1,
        explain: "Integrity and authenticity are separate. Recomputing restores integrity for altered content, but the signature won't verify — authenticity fails.",
      },
    },
    {
      id: "audit-limits",
      title: "Audit, immutability, and being precise about proof",
      objective: "Know what Veriark's audit trail proves — and what it does not — so you describe it correctly.",
      blocks: [
        { p: "Every consequential action at Veriark is logged and hash-chained, and the chain head is sealed to Raptor's independent ledger. Append-only tables (case notes, AI investigations, the audit log, and your own training completions) are tamper-evident by recompute and, in production, tamper-proof at the database level — the app role can insert but never edit or delete them." },
        { p: "Now the precise limit you must state correctly to clients: a hash chain proves that the entries which ARE recorded have not been altered. It does NOT prove that no entry was ever omitted — if an action was simply never logged, there's no gap to detect. Claim the first; never claim the second. This precision is exactly what makes an auditor trust us." },
        { callout: "Being exact about what a control does and doesn't prove isn't a weakness to hide — it's why a regulator, an auditor, or a court can rely on us. Vagueness and overstatement are how competitors lose credibility.", tone: "key" },
      ],
      check: {
        q: "What can Veriark's hash-chained audit log prove?",
        options: [
          "That no action was ever left unlogged",
          "That the entries which ARE recorded haven't been tampered with — but not that none were omitted",
          "That every analyst was honest",
          "The identity of every attacker",
        ],
        answer: 1,
        explain: "It proves recorded entries are untampered; it cannot prove non-omission. State that boundary precisely.",
      },
    },
    {
      id: "ai-investigator",
      title: "The AI Investigator: capability without agency",
      objective: "Understand how Veriark uses AI to help you — and the one thing it structurally cannot do.",
      blocks: [
        { p: "Veriark has an AI Investigator that triages an incident under the full governance spine: its reasoning is itself authorized, it uses only READ-ONLY tools within a bounded budget, and its whole reasoning is sealed as signed evidence. It helps you by surfacing context and a proposed disposition fast." },
        { p: "But here's the invariant that keeps it safe: the Investigator has no sensor and no action path. It CANNOT act on any system. Its output is a recommendation that pre-fills your human gate — you still decide. If it were ever wrong or manipulated (e.g. prompt injection), the worst case is a misleading recommendation a human reviews, never an unauthorized action." },
        { callout: "Treat the AI's verdict as a well-evidenced recommendation, not a decision. You are the decider. That's human sovereignty built into the architecture, not promised in a settings page.", tone: "key" },
      ],
      check: {
        q: "What can the Veriark AI Investigator NOT do?",
        options: [
          "Read incident data",
          "Take any action on a system — it has no sensor and no action path; it only reads and recommends",
          "Produce a recommendation",
          "Be wrong",
        ],
        answer: 1,
        explain: "It reads and recommends but cannot act. Its recommendation pre-fills your human gate; you make the consequential call.",
      },
    },
    {
      id: "honesty-ethic",
      title: "The honesty discipline (capstone)",
      objective: "Internalize the professional ethic that is non-negotiable at Veriark — it's the brand and the moat.",
      blocks: [
        { p: "Everything in this onboarding can be undone by one bad habit: overclaiming — saying a control is stronger, more certain, or more advanced than it is. The pull is constant, because \"impressive\" sells and \"precise\" sounds modest. Veriark's entire value is that our claims are true and checkable, so resisting that pull is the job, not a nicety." },
        { p: "Hold these, always:" },
        { list: [
          "Label simulated or mock capability as simulated — never imply a live tool is connected when it isn't.",
          "Show \"not sealed\" honestly when there's no live ledger — don't fake an anchor.",
          "Say deterministic when it's deterministic; never relabel it as behavioral AI.",
          "Call \"validation\" live-incident correlation, not penetration testing.",
          "State exactly what a proof proves — untampered entries, not non-omission.",
        ] },
        { callout: "The through-line of your whole time here: honest-and-provable beats impressive-and-assumed, every time. Your credibility — and Veriark's — is the asset; overclaiming is how you spend it all at once. When you feel the pull to make something sound more finished or advanced than it is, that pull is the thing to resist.", tone: "key" },
      ],
      check: {
        q: "A client asks whether a not-yet-connected response tool is \"live.\" What do you say?",
        options: [
          "Say it's live to keep them confident",
          "Tell them honestly it's a defined, not-yet-connected seam — simulated until their tool is wired",
          "Avoid the question",
          "Say it's \"basically live\"",
        ],
        answer: 1,
        explain: "Honest framing is the moat. Simulated means simulated. Overclaiming destroys the one thing Veriark sells: verifiable truth.",
      },
    },
  ],
};

export const MODULES = { customer: customerModule, analyst: analystModule, grad: gradStudentModule };
