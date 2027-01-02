#!/usr/bin/env node
// Uniformity & completion gate (Verification Gauntlet Area 16, mechanized).
//
// The gauntlet grades "one governance spine, honest-labeling vocabulary consistent,
// ZERO reachable TODO/stub" at verify time — too late to change what shipped. This
// script holds the deterministic slice of that check at CI time: no reachable
// unfinished-work marker may reach the default branch in shipped source.
//
// Deliberately narrow and deterministic (no model, no network): it scans shipped
// source (src/, bin/, public/) for unfinished-work markers. It is the FIRST gate;
// grow it as new mechanizable invariants graduate (SAPIENT: corrections become
// mechanisms, not more prose). Judgment-laden uniformity (vocabulary drift, spine
// count) stays with the human gauntlet pass.
//
// Exit 0 = clean; exit 1 = a marker was found (prints file:line).

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, extname } from "node:path";

// public/ is included: it ships browser JS to real users, so an unfinished-work
// marker there is as reachable as one in src/. (HTML is not scanned — SCAN_EXT is
// JS only — to avoid false positives on prose content.)
const ROOTS = ["src", "bin", "public"];
const SCAN_EXT = new Set([".js", ".mjs", ".cjs", ".ts"]);
// Whole-word markers for UNFINISHED work only. Deliberately excludes STUB/WIP/
// PLACEHOLDER: "STUB" is part of this codebase's intentional honest-labeling
// vocabulary (the StubGov demo governor, "STUB — no RAPTOR_API_KEY" runtime state)
// — a finished, labelled seam, not unfinished work. Distinguishing an intentional
// stub from an abandoned one is judgment; that stays with the human gauntlet pass.
// This gate holds only the false-positive-free slice: TODO/FIXME/XXX/HACK.
const MARKER = /\b(TODO|FIXME|XXX|HACK)\b/;

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const p = join(dir, name);
    const s = statSync(p);
    if (s.isDirectory()) walk(p, out);
    else if (SCAN_EXT.has(extname(name))) out.push(p);
  }
  return out;
}

const hits = [];
for (const root of ROOTS) {
  let files = [];
  try { files = walk(root); } catch { continue; } // root absent → skip
  for (const file of files) {
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, i) => {
      if (MARKER.test(line)) hits.push(`${file}:${i + 1}: ${line.trim()}`);
    });
  }
}

if (hits.length) {
  console.error(`✗ uniformity scan FAILED — ${hits.length} reachable unfinished-work marker(s) in shipped source:`);
  for (const h of hits) console.error(`  ${h}`);
  console.error("\nThe gauntlet's Area-16 invariant is zero reachable unfinished-work markers. Finish the work or remove the marker.");
  process.exit(1);
}
console.log("✓ uniformity scan clean — no reachable TODO/FIXME/XXX/HACK in src/, bin/, or public/.");
