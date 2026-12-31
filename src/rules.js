// A4 — correlation / detection rules. These are DETERMINISTIC threshold rules over a window of raw events
// (not ML/AI detection — we don't claim that). Each rule watches one event_type, groups events by a field,
// and fires when a metric (count | distinct values of a field | sum of a field) crosses a threshold within
// a window. A fired rule RAISES a governed incident (via the normal pipeline), deduped per entity+window.
// Vendor-neutral: rules read generic event fields a client's log shipper populates.

const gb = (bytes) => (Number(bytes) / 1073741824).toFixed(2);

export const RULES = Object.freeze({
  brute_force_auth: {
    key: "brute_force_auth", name: "Credential attack (brute force / stuffing)",
    description: "Many failed logins from one source IP in a short window.",
    plane: "identity", subjectKind: "source", mitre: "T1110",
    eventType: "auth_failure", windowMin: 10, groupField: "source_ip", metric: { type: "count" }, threshold: 10, severity: "high",
    finding: (entity, value, win) => ({
      summary: `Credential attack: ${value} failed logins from ${entity} in ${win} min`,
      target: entity, rule: `Auth: ${value} failed logins / ${win} min`,
      sources: ["Veriark correlation rule: brute_force_auth", `source IP ${entity}`], indicators: [entity], severity: "high",
    }),
  },
  password_spray: {
    key: "password_spray", name: "Password spray (one source, many accounts)",
    description: "One source failing logins against many distinct accounts (low-and-slow spray).",
    plane: "identity", subjectKind: "source", mitre: "T1110.003",
    eventType: "auth_failure", windowMin: 30, groupField: "source_ip", metric: { type: "distinct", field: "actor" }, threshold: 8, severity: "high",
    finding: (entity, value, win) => ({
      summary: `Password spray: ${entity} attempted ${value} distinct accounts in ${win} min`,
      target: entity, rule: `Auth: ${value} distinct accounts from one source / ${win} min`,
      sources: ["Veriark correlation rule: password_spray", `source IP ${entity}`], indicators: [entity], severity: "high",
    }),
  },
  port_scan: {
    key: "port_scan", name: "Port scan",
    description: "One source touching many distinct ports in a short window.",
    plane: "network", subjectKind: "source", mitre: "T1046",
    eventType: "connection", windowMin: 5, groupField: "source_ip", metric: { type: "distinct", field: "dest_port" }, threshold: 15, severity: "medium",
    finding: (entity, value, win) => ({
      summary: `Port scan: ${entity} probed ${value} distinct ports in ${win} min`,
      target: entity, rule: `Netflow: ${value} distinct ports / ${win} min`,
      sources: ["Veriark correlation rule: port_scan", `source IP ${entity}`], indicators: [entity], severity: "medium",
    }),
  },
  c2_beacon: {
    key: "c2_beacon", name: "C2 beaconing (repeated outbound)",
    description: "Many outbound connections to the same external destination (beaconing pattern).",
    plane: "network", subjectKind: "destination", mitre: "T1071",
    eventType: "connection", windowMin: 30, groupField: "dest_ip", metric: { type: "count" }, threshold: 12, severity: "critical",
    finding: (entity, value, win) => ({
      summary: `Possible C2 beaconing: ${value} outbound connections to ${entity} in ${win} min`,
      target: entity, rule: `Netflow: ${value} connections to one external host / ${win} min`,
      sources: ["Veriark correlation rule: c2_beacon", `destination ${entity}`], indicators: [entity], severity: "critical",
    }),
  },
  impossible_travel: {
    key: "impossible_travel", name: "Impossible travel",
    description: "Successful logins for one account from multiple countries within an implausible window.",
    plane: "identity", subjectKind: "account", mitre: "T1078",
    eventType: "auth_success", windowMin: 60, groupField: "actor", metric: { type: "distinct", field: "country" }, threshold: 2, severity: "high",
    finding: (entity, value, win) => ({
      summary: `Impossible travel: ${entity} signed in from ${value} countries within ${win} min`,
      target: entity, rule: `Auth: logins from ${value} countries / ${win} min`,
      sources: ["Veriark correlation rule: impossible_travel", `account ${entity}`], indicators: [], severity: "high",
    }),
  },
  data_exfil_volume: {
    key: "data_exfil_volume", name: "Data exfiltration (volume)",
    description: "Large aggregate outbound data from one host in a short window.",
    plane: "data", subjectKind: "host", mitre: "T1048",
    eventType: "egress", windowMin: 10, groupField: "source_host", metric: { type: "sum", field: "bytes" }, threshold: 1073741824, severity: "medium",
    finding: (entity, value, win) => ({
      summary: `Large egress: ${entity} sent ${gb(value)} GB outbound in ${win} min`,
      target: entity, rule: `DLP: ${gb(value)} GB egress / ${win} min`,
      sources: ["Veriark correlation rule: data_exfil_volume", `host ${entity}`], indicators: [], severity: "medium",
    }),
  },
  // E4 — ITDR identity-plane detections (modern identity attacks A4 didn't cover; account-subject).
  mfa_bombing: {
    key: "mfa_bombing", name: "MFA fatigue / push bombing",
    description: "A burst of MFA challenges for one account — an attacker with the password spamming push prompts to coerce an approval.",
    plane: "identity", subjectKind: "account", mitre: "T1621",
    eventType: "mfa_challenge", windowMin: 10, groupField: "actor", metric: { type: "count" }, threshold: 6, severity: "high",
    finding: (entity, value, win) => ({
      summary: `MFA push-bombing: ${value} MFA challenges for ${entity} in ${win} min — possible fatigue attack`,
      target: entity, rule: `Identity: ${value} MFA challenges / ${win} min`,
      sources: ["Veriark correlation rule: mfa_bombing", `account ${entity}`], indicators: [], severity: "high",
    }),
  },
  privilege_escalation: {
    key: "privilege_escalation", name: "Privilege escalation (account manipulation)",
    description: "One account granted multiple privileges/roles in a short window — account-manipulation / sudden entitlement growth.",
    plane: "identity", subjectKind: "account", mitre: "T1098",
    eventType: "privilege_grant", windowMin: 60, groupField: "actor", metric: { type: "distinct", field: "privilege" }, threshold: 3, severity: "high",
    finding: (entity, value, win) => ({
      summary: `Privilege escalation: ${entity} was granted ${value} distinct privileges in ${win} min`,
      target: entity, rule: `Identity: ${value} privilege grants / ${win} min`,
      sources: ["Veriark correlation rule: privilege_escalation", `account ${entity}`], indicators: [], severity: "high",
    }),
  },
});

// E4 — identity-plane helpers. plane ∈ identity|network|data; subjectKind ∈ account|source|host|destination.
export const PLANES = Object.freeze(["identity", "network", "data"]);
export const rulePlane = (key) => RULES[key]?.plane ?? null;
export const ruleSubjectKind = (key) => RULES[key]?.subjectKind ?? null;
export const identityRuleKeys = () => Object.values(RULES).filter((r) => r.plane === "identity").map((r) => r.key);

export const rulesForEventType = (type) => Object.values(RULES).filter((r) => r.eventType === type);

// Dedupe key: one incident per (rule, entity) per window bucket. nowMs/window-bucketed so a sustained
// attack that keeps tripping the rule collapses into a single incident for that window.
export function detectKey(ruleKey, entity, nowMs, windowMin) {
  const bucket = Math.floor(nowMs / (windowMin * 60_000));
  return `${ruleKey}:${entity}:${bucket}`;
}

export const getRule = (key) => RULES[key] || null;

// Parse a detect key (`ruleKey:entity:bucket`) back into its parts. entity may itself contain ':' in
// principle (it won't for IP/host/actor), so take ruleKey from the front, bucket from the end, entity
// the middle. Returns null if it doesn't look like a detect key.
export function parseDetectKey(externalId) {
  const s = String(externalId || "");
  const parts = s.split(":");
  if (parts.length < 3) return null;
  const ruleKey = parts[0];
  const bucket = parts[parts.length - 1];
  const entity = parts.slice(1, -1).join(":");
  if (!RULES[ruleKey] || !entity) return null;
  return { ruleKey, entity, bucket: Number(bucket) };
}

export function detectionCatalogue() {
  return Object.values(RULES).map((r) => ({
    key: r.key, name: r.name, description: r.description, eventType: r.eventType,
    windowMin: r.windowMin, threshold: r.threshold, metric: r.metric.type, severity: r.severity,
    plane: r.plane, subjectKind: r.subjectKind, mitre: r.mitre,
  }));
}
