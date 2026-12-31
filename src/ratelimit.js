// Minimal in-memory sliding-window rate limiter (single process). Bounds how often one actor may trigger
// an expensive operation — e.g. a live-model AI investigation (B7) — so a mutate-capable analyst cannot
// spam metered model calls. NOT distributed: at single-instance scale this is the whole control; when the
// app scales horizontally this must move to a shared store (see the B7 sunset note). Pure logic with an
// injectable clock so it is unit-testable without wall-clock flakiness.
export function makeRateLimiter({ max, windowMs, pruneEvery = 500 }) {
  const hits = new Map(); // key -> ascending timestamps within the window
  let sincePrune = 0;
  const api = {
    // Records the hit and returns { allowed, retryAfterMs }. When blocked, nothing is recorded and
    // retryAfterMs says when the oldest in-window hit ages out.
    check(key, now = Date.now()) {
      // Self-pruning so idle keys can't accumulate unbounded (gauntlet Area-8 fold): every `pruneEvery`
      // checks, drop stale entries. Cheap (O(keys) amortized once per 500 calls); keeps the Map bounded
      // without a scheduler. (Distributed rate-limit remains the B7 horizontal-scale sunset.)
      if (++sincePrune >= pruneEvery) { sincePrune = 0; api.prune(now); }
      const arr = (hits.get(key) || []).filter((t) => t > now - windowMs);
      if (arr.length >= max) {
        hits.set(key, arr);
        return { allowed: false, retryAfterMs: Math.max(0, arr[0] + windowMs - now) };
      }
      arr.push(now);
      hits.set(key, arr);
      return { allowed: true, retryAfterMs: 0 };
    },
    // Opportunistic cleanup hook (optional) so the Map can't grow unbounded across many idle keys.
    prune(now = Date.now()) {
      for (const [k, arr] of hits) {
        const live = arr.filter((t) => t > now - windowMs);
        if (live.length) hits.set(k, live); else hits.delete(k);
      }
    },
    _size() { return hits.size; },
  };
  return api;
}
