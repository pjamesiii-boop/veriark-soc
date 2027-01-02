/* Veriark training — shared interactive document renderer. Exposed as window.VeriarkTraining.
   Renders a module (from the authed API) as a readable document with a progress rail, per-section
   knowledge checks with immediate feedback, try-it links, and completion state (localStorage). */
(function () {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // Defense-in-depth for future content authors: only same-origin/http(s) links (no javascript: etc.),
  // and a fixed tone whitelist so a callout tone can never break out of its class attribute.
  const safeHref = (h) => { const s = String(h ?? ""); return /^(https?:\/\/|\/|#)/.test(s) ? s : "#"; };
  const safeTone = (t) => (["key", "info", "warn"].includes(t) ? t : "info");
  const fmtDate = (d) => { try { return new Date(d).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" }); } catch { return ""; } };

  const store = {
    key: (id) => `veriark-training:${id}`,
    read(id) { try { const v = JSON.parse(localStorage.getItem(store.key(id))); return v && typeof v === "object" ? v : {}; } catch { return {}; } },
    write(id, obj) { try { localStorage.setItem(store.key(id), JSON.stringify(obj)); } catch { /* private mode: progress just won't persist */ } },
  };

  const CALLOUT_IC = { key: "★", info: "i", warn: "!" };

  function renderBlock(b) {
    if (b.p) return `<p>${esc(b.p)}</p>`;
    if (b.list) return `<ul>${b.list.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
    if (b.steps) return `<ol>${b.steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ol>`;
    if (b.term) return `<p class="term"><b>${esc(b.term)}</b> — ${esc(b.def)}</p>`;
    if (b.callout) return `<div class="callout ${safeTone(b.tone)}"><span class="ic" aria-hidden="true">${CALLOUT_IC[b.tone] || "i"}</span><div>${esc(b.callout)}</div></div>`;
    return "";
  }

  function sectionHTML(s, i) {
    const tryIt = s.tryIt
      ? `<div class="tryit noprint"><span class="tlabel">Try it</span><span class="tnote">${esc(s.tryIt.note || "")}</span><a class="btn primary" href="${esc(safeHref(s.tryIt.href))}" target="_blank" rel="noopener">${esc(s.tryIt.label)} ↗</a></div>`
      : "";
    const refs = (s.refs && s.refs.length)
      ? `<div class="refs"><span class="rk">Further reading</span><ul>${s.refs.map((r) => `<li><a href="${esc(safeHref(r.href))}" target="_blank" rel="noopener">${esc(r.label)} ↗</a></li>`).join("")}</ul></div>`
      : "";
    const check = s.check
      ? `<div class="check" data-answer="${s.check.answer}">
           <div class="qk">Check your understanding</div>
           <div class="q" id="q-${esc(s.id)}">${esc(s.check.q)}</div>
           <div class="opts" role="group" aria-labelledby="q-${esc(s.id)}">
             ${s.check.options.map((o, oi) => `<button type="button" class="opt" data-i="${oi}"><span class="mk" aria-hidden="true">${String.fromCharCode(65 + oi)}</span><span>${esc(o)}</span></button>`).join("")}
           </div>
           <div class="feedback" hidden></div>
         </div>`
      : "";
    return `<section class="card" id="s-${esc(s.id)}" data-sid="${esc(s.id)}">
      <div class="snum">Section ${i + 1}</div>
      <h2>${esc(s.title)}</h2>
      ${s.objective ? `<div class="objective"><span class="ic" aria-hidden="true">◎</span><div><b>You'll learn:</b> ${esc(s.objective)}</div></div>` : ""}
      <div class="prose">${(s.blocks || []).map(renderBlock).join("")}</div>
      ${tryIt}
      ${refs}
      ${check}
    </section>`;
  }

  function render(opts) {
    const { mount, module } = opts;
    const mod = module;
    const state = store.read(mod.id);          // { done: {sectionId:true}, completedAt }
    state.done = state.done || {};
    const total = mod.sections.length;
    const countDone = () => mod.sections.filter((s) => state.done[s.id]).length;

    const toc = mod.sections.map((s, i) => `
      <a href="#s-${esc(s.id)}" data-sid="${esc(s.id)}" class="${state.done[s.id] ? "done" : ""}">
        <span class="tnum">${i + 1}</span>
        <span class="dot" aria-hidden="true">${state.done[s.id] ? "✓" : ""}</span>
        <span>${esc(s.title)}</span>
      </a>`).join("");

    mount.innerHTML = `
      <div class="layout">
        <aside class="rail noprint" aria-label="Contents and progress">
          <div class="progwrap">
            <div class="progtext"><b class="pc">${countDone()}</b> of <b>${total}</b> sections complete</div>
            <div class="progbar"><i class="pfill"></i></div>
            <button class="btn ghost" style="margin-top:12px;width:100%;font-size:13px" data-print>Save / print this document</button>
          </div>
          <h2>Contents</h2>
          <nav class="toc">${toc}</nav>
        </aside>
        <div class="doc">
          <div class="complete" id="completeBanner" hidden>
            <span class="ic" aria-hidden="true">✓</span>
            <div><h2>Training complete</h2><p>You've completed <b>${esc(mod.title)}</b><span class="when"></span>. You can revisit any section anytime.</p><p class="record-status" hidden></p></div>
          </div>
          <header class="doc-head">
            <div class="eyebrow">${esc(mod.audience)} · Training</div>
            <h1>${esc(mod.title)}</h1>
            <p>${esc(mod.subtitle || "")}</p>
            <div class="doc-meta">
              <span>${total} sections</span>
              ${mod.estMinutes ? `<span>~${mod.estMinutes} min</span>` : ""}
              <span>Interactive · progress saves in this browser</span>
            </div>
          </header>
          ${mod.sections.map(sectionHTML).join("")}
        </div>
      </div>`;

    const pfill = mount.querySelector(".pfill");
    const pc = mount.querySelector(".pc");
    const banner = mount.querySelector("#completeBanner");
    const whenEl = banner.querySelector(".when");
    let firedComplete = false;

    function refreshProgress() {
      const n = countDone();
      pc.textContent = n;
      pfill.style.width = `${Math.round((n / total) * 100)}%`;
      mod.sections.forEach((s) => {
        const a = mount.querySelector(`.toc a[data-sid="${CSS.escape(s.id)}"]`);
        if (a) { a.classList.toggle("done", !!state.done[s.id]); a.querySelector(".dot").textContent = state.done[s.id] ? "✓" : ""; }
      });
      if (n === total) {
        if (!state.completedAt) { state.completedAt = new Date().toISOString(); store.write(mod.id, state); }
        whenEl.textContent = state.completedAt ? ` on ${fmtDate(state.completedAt)}` : "";
        banner.hidden = false;
        if (!firedComplete && typeof opts.onComplete === "function") { firedComplete = true; opts.onComplete(mod.id, banner); }
      } else {
        banner.hidden = true;
      }
    }

    function markDone(sid) {
      if (state.done[sid]) return;
      state.done[sid] = true;
      store.write(mod.id, state);
      refreshProgress();
    }

    // Knowledge-check interaction: immediate feedback; a correct answer completes the section.
    mount.querySelectorAll("section.card").forEach((sec) => {
      const check = sec.querySelector(".check");
      if (!check) return; // no-check sections complete on scroll (observer below)
      const answer = Number(check.dataset.answer);
      const fb = check.querySelector(".feedback");
      const sdata = mod.sections.find((x) => x.id === sec.dataset.sid);
      check.querySelectorAll(".opt").forEach((btn) => {
        btn.addEventListener("click", () => {
          const i = Number(btn.dataset.i);
          check.querySelectorAll(".opt").forEach((b) => { b.classList.remove("wrong"); });
          if (i === answer) {
            btn.classList.add("correct");
            check.querySelectorAll(".opt").forEach((b) => { b.disabled = true; });
            fb.className = "feedback ok"; fb.hidden = false;
            fb.innerHTML = `<span class="ic" aria-hidden="true">✓</span><div><b>Correct.</b> ${esc(sdata.check.explain)}</div>`;
            markDone(sec.dataset.sid);
          } else {
            btn.classList.add("wrong");
            btn.querySelector(".mk").textContent = "✕";
            fb.className = "feedback no"; fb.hidden = false;
            fb.innerHTML = `<span class="ic" aria-hidden="true">!</span><div>Not quite — try again. Re-read the section above if you need to.</div>`;
          }
        });
      });
    });

    // Sections without a check complete when scrolled into view, so progress can still reach 100%.
    // (All current sections carry a check; this is the correct fallback for future check-less content.)
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver((entries) => {
        entries.forEach((e) => { if (e.isIntersecting) { markDone(e.target.dataset.sid); io.unobserve(e.target); } });
      }, { threshold: 0.6 });
      mount.querySelectorAll("section.card").forEach((sec) => { if (!sec.querySelector(".check")) io.observe(sec); });
    }

    // Scroll-spy: highlight the current section in the TOC.
    if ("IntersectionObserver" in window) {
      const spy = new IntersectionObserver((entries) => {
        entries.forEach((e) => {
          if (e.isIntersecting) {
            mount.querySelectorAll(".toc a").forEach((a) => a.classList.remove("current"));
            const a = mount.querySelector(`.toc a[data-sid="${CSS.escape(e.target.dataset.sid)}"]`);
            if (a) a.classList.add("current");
          }
        });
      }, { rootMargin: "-40% 0px -55% 0px" });
      mount.querySelectorAll("section.card").forEach((s) => spy.observe(s));
    }

    // Smooth in-page nav + print.
    mount.querySelectorAll('.toc a[href^="#"]').forEach((a) => {
      a.addEventListener("click", (e) => {
        const t = document.querySelector(a.getAttribute("href"));
        if (t) { e.preventDefault(); t.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); history.replaceState(null, "", a.getAttribute("href")); }
      });
    });
    const printBtn = mount.querySelector("[data-print]");
    if (printBtn) printBtn.addEventListener("click", () => window.print());

    refreshProgress();
  }

  window.VeriarkTraining = { render };
})();
