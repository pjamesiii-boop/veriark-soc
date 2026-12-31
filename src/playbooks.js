// Governed response playbooks (SOAR). A playbook is a NAMED, VERSIONED, ordered sequence of response
// steps. Each step runs through the SAME governed spine as a single containment — Raptor authorize →
// human gate (deny-by-default) → vendor-neutral execute → recomputable evidence anchored to Raptor —
// so a multi-step response is a chain of individually-gated, individually-evidenced actions, not one
// blanket "respond". Steps are vendor-neutral (the Sensor maps an action to whatever tool a client runs).
//
// Each step: { action, title, autoSafe }.  autoSafe=true ⇒ read-only/non-consequential ⇒ auto-executes
// after an authorize-allow (still evidenced); autoSafe=false ⇒ HELD for a human (the default).
// The Raptor operation for a step is `soc.<action>`. (Authoring custom per-client playbooks in the UI is
// a later increment — this is the governed library + run engine.)

export const PLAYBOOKS = Object.freeze({
  c2_response: {
    key: "c2_response", name: "C2 / beaconing response", version: 1,
    description: "Contain a host beaconing to command-and-control and cut the channel.",
    steps: [
      { action: "isolate_host", title: "Isolate the affected host from the network", autoSafe: false },
      { action: "block_indicator", title: "Block the malicious indicator at the perimeter", autoSafe: false },
      { action: "collect_triage", title: "Collect forensic triage from the host (read-only)", autoSafe: true },
      { action: "disable_account", title: "Disable the compromised user account", autoSafe: false },
    ],
  },
  credential_attack: {
    key: "credential_attack", name: "Credential attack response", version: 1,
    description: "Shut down an active credential-stuffing / account-takeover attempt.",
    steps: [
      { action: "block_source_ip", title: "Block the attacking source IP at the gateway", autoSafe: false },
      { action: "disable_account", title: "Disable the targeted account", autoSafe: false },
      { action: "force_password_reset", title: "Force a password reset on the account", autoSafe: false },
      { action: "notify_user", title: "Notify the affected user (read-only)", autoSafe: true },
    ],
  },
  ransomware_precursor: {
    key: "ransomware_precursor", name: "Ransomware pre-stage response", version: 1,
    description: "Halt a ransomware precursor (shadow-copy deletion / encryptor staging) before encryption.",
    steps: [
      { action: "isolate_host", title: "Isolate the affected host from the network", autoSafe: false },
      { action: "kill_process", title: "Terminate the malicious process", autoSafe: false },
      { action: "preserve_snapshot", title: "Preserve a forensic snapshot of the host", autoSafe: false },
      { action: "disable_account", title: "Disable the compromised user account", autoSafe: false },
    ],
  },
  account_compromise: {
    key: "account_compromise", name: "Account-compromise (ITDR) response", version: 1,
    description: "Lock down a compromised IDENTITY on the identity plane — revoke its active access, reset credentials, and force re-enrolment. Each step is governed, gated, and signed.",
    steps: [
      { action: "disable_account", title: "Disable the compromised account", autoSafe: false },
      { action: "revoke_sessions", title: "Revoke all active sessions & refresh tokens", autoSafe: false },
      { action: "force_password_reset", title: "Force a password reset", autoSafe: false },
      { action: "require_step_up_mfa", title: "Require MFA re-enrolment / step-up on next sign-in", autoSafe: false },
      { action: "notify_user", title: "Notify the affected user (read-only)", autoSafe: true },
    ],
  },
  exposure_remediation: {
    key: "exposure_remediation", name: "Exposure remediation (CTEM mobilization)", version: 1,
    description: "Close out a prioritized attack-surface exposure — patch or mitigate the asset, shrink the exposure, and verify. Each asset-touching step is governed, gated, and signed.",
    steps: [
      { action: "apply_patch", title: "Apply the vendor patch / update to the affected asset", autoSafe: false },
      { action: "close_exposed_service", title: "Close the exposed port / disable the vulnerable service", autoSafe: false },
      { action: "apply_mitigation", title: "Apply the compensating control / mitigation", autoSafe: false },
      { action: "verify_remediation", title: "Re-check the asset to confirm the exposure is closed (read-only)", autoSafe: true },
    ],
  },
  data_exfiltration: {
    key: "data_exfiltration", name: "Data-exfiltration response", version: 1,
    description: "Cut off an in-progress data exfiltration to an unsanctioned destination.",
    steps: [
      { action: "block_destination", title: "Block the exfiltration destination", autoSafe: false },
      { action: "isolate_host", title: "Isolate the source host from the network", autoSafe: false },
      { action: "collect_triage", title: "Collect forensic triage from the host (read-only)", autoSafe: true },
    ],
  },
});

// A compact catalogue for the UI's playbook picker (no step internals needed to choose one).
export function playbookCatalogue() {
  return Object.values(PLAYBOOKS).map((p) => ({
    key: p.key, name: p.name, version: p.version, description: p.description,
    steps: p.steps.length, consequentialSteps: p.steps.filter((s) => !s.autoSafe).length,
  }));
}

export function getPlaybook(key) {
  return PLAYBOOKS[key] || null;
}
