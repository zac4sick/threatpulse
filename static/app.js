"use strict";
// ThreatPulse front end.
// Security: feed data is untrusted. The DOM is built with textContent only (never innerHTML),
// and only http(s) links are rendered.
(() => {
  // ------------------------------------------------------------------ helpers
  const SVG = "http://www.w3.org/2000/svg";
  const $ = id => document.getElementById(id);
  const $$ = sel => Array.from(document.querySelectorAll(sel));
  const el = (tag, attrs = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false && k !== "") n.append(k instanceof Node ? k : String(k));
    return n;
  };
  const svg = (tag, attrs = {}, ...kids) => {
    const n = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    for (const k of kids) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return n;
  };
  const safeUrl = u => (typeof u === "string" && /^https?:\/\//i.test(u)) ? u : null;
  const ext = (u, text, cls) => safeUrl(u) ? el("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: cls }, text) : el("span", {}, text);
  const host = u => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch { return u; } };
  const fmt = n => n >= 1e9 ? (n / 1e9).toFixed(1) + "B" : n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? Math.round(n / 1e3) + "K" : String(n);
  const DAY = 864e5;
  const today = () => new Date(new Date().toISOString().slice(0, 10)).getTime();
  const daysFrom = d => d ? Math.round((Date.parse(d.slice(0, 10)) - today()) / DAY) : null;
  const ago = iso => {
    const m = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 6e4));
    return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`;
  };
  const relDay = d => { const n = daysFrom(d); return n === null || isNaN(n) ? "" : n === 0 ? "today" : n === -1 ? "yesterday" : n < 0 ? `${-n} days ago` : `in ${n} days`; };
  const defang = s => String(s).replace(/^http/i, "hxxp").replace(/\./g, "[.]");
  const regionName = (() => { try { const dn = new Intl.DisplayNames(["en"], { type: "region" }); return c => { try { return c ? dn.of(c) : ""; } catch { return c; } }; } catch { return c => c; } })();
  const store = {
    get: k => { try { return localStorage.getItem(k); } catch { return null; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
  };
  let toastT;
  const toast = msg => { const t = $("toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("show"), 1600); };
  const copy = async (text, label) => { try { await navigator.clipboard.writeText(text); toast(`Copied ${label}`); } catch { toast("Copy not allowed here"); } };

  // ------------------------------------------------------------------ state
  let DATA = null;
  const S = {
    tab: "vulns", region: store.get("tp-region") === "sa" ? "sa" : "global",
    chip: "all", q: "", sort: "risk", vLimit: 20, rq: "", rg: "", rLimit: 60, bq: "", bkind: "all", bLimit: 40,
  };
  const watchList = () => $("watch").value.split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
  // Watchlist (Phase 4): vendors live in the "My stack" field (tp-watch); other types in tp-watchlist.
  const WL_TYPES = { vendor: "Vendor / product", cve: "CVE", group: "Ransomware group", country: "Country (2-letter)", sector: "Sector", domain: "Company or domain", keyword: "Keyword" };
  const WL = (() => {
    let o = {};
    try { o = JSON.parse(store.get("tp-watchlist") || "{}") || {}; } catch { o = {}; }
    const out = {};
    for (const t of Object.keys(WL_TYPES)) out[t] = Array.isArray(o[t]) ? o[t].filter(x => typeof x === "string" && x.length <= 80).slice(0, 100) : [];
    return out;
  })();
  const wlSave = () => store.set("tp-watchlist", JSON.stringify(Object.fromEntries(Object.entries(WL).filter(([t]) => t !== "vendor"))));
  const wlNorm = (t, v) => { v = String(v).trim(); return t === "cve" || t === "country" ? v.toUpperCase() : v.toLowerCase(); };
  const isWatched = v => v.watch || watchList().some(w => `${v.vendor} ${v.product} ${v.title}`.toLowerCase().includes(w));
  const PR = { P1: 0, P2: 1, P3: 2, P4: 3 };
  const CATS = ["Critical", "High", "Medium", "Low", "Informational"];
  const risk = v => v.risk || { score: 0, category: "Informational", factors: [] };
  const TABS = ["vulns", "briefing", "watch", "ransomware", "breaches", "outages", "intel", "actors", "graph", "trends", "sources"];

  // ------------------------------------------------------------------ vulnerabilities
  function vulnRows() {
    const q = S.q.toLowerCase();
    let rows = DATA.vulns.filter(v => {
      if (S.chip === "kev" && !v.kev) return false;
      if (S.chip === "ransomware" && !v.ransomware) return false;
      if (S.chip === "watch" && !isWatched(v)) return false;
      if (CATS.includes(S.chip) && risk(v).category !== S.chip) return false;
      if (S.chip === "poc" && (risk(v).exploit || {}).level === "none known") return false;
      return !q || `${v.id} ${v.title} ${v.vendor} ${v.product} ${v.name || ""}`.toLowerCase().includes(q);
    });
    const by = {
      risk: (a, b) => risk(b).score - risk(a).score || (b.date || "").localeCompare(a.date || ""),
      priority: (a, b) => PR[a.priority] - PR[b.priority] || (b.date || "").localeCompare(a.date || ""),
      newest: (a, b) => (b.published || b.date || "").localeCompare(a.published || a.date || ""),
      modified: (a, b) => (b.modified || "").localeCompare(a.modified || ""),
      due: (a, b) => (a.due || "9999").localeCompare(b.due || "9999"),
      epss: (a, b) => (b.epss || 0) - (a.epss || 0),
    }[S.sort];
    rows = rows.sort(by).sort((a, b) => isWatched(b) - isWatched(a)); // your stack first, stable
    return rows;
  }

  function dueBadge(v) {
    if (!v.due) return null;
    const n = daysFrom(v.due);
    const cls = n < 0 ? "b hot" : n <= 3 ? "b warn" : "b";
    const txt = n < 0 ? `Overdue ${-n}d` : n === 0 ? "Due today" : `Due in ${n}d`;
    return el("span", { class: cls, title: `CISA deadline ${v.due}` }, txt);
  }

  const SSVC_TXT = { active: "Exploitation: active", poc: "Exploitation: PoC", none: "Exploitation: none" };

  function whyScore(r) {
    return el("div", { class: "why" },
      el("table", {}, el("caption", {}, `ThreatPulse risk score ${r.score}/100 · ${r.category} · ${r.completeness || ""}`),
        el("tbody", {}, (r.factors || []).map(f => el("tr", {},
          el("th", { scope: "row" }, f.name),
          el("td", { class: "pts" }, `${f.points}/${f.max}`),
          el("td", {}, f.evidence))))),
      r.floor && el("p", { class: "fix" }, r.floor),
      el("p", { class: "fix" }, "Derived by ThreatPulse; source scores are shown unchanged. ",
        ext("https://github.com/zac4sick/threatpulse/blob/main/docs/METHODOLOGY.md", "How it's calculated")));
  }

  function card(v) {
    const ai = v.ai || {}, r = risk(v), en = v.enrich || {}, rec = en.record || {}, poc = en.poc || {}, ssvc = rec.ssvc || {};
    const cv = r.cvss;
    const advisory = (rec.refs || []).filter(x => x.tags.includes("vendor-advisory")).map(x => safeUrl(x.url)).find(Boolean)
      || (v.links || []).map(safeUrl).find(Boolean);
    const patch = (rec.refs || []).filter(x => x.tags.includes("patch")).map(x => safeUrl(x.url)).find(Boolean);
    const aff = (rec.affected || []).filter(a => a.versions && a.versions.length);
    const more = el("details", { class: "more" }, el("summary", {}, "Why this score, affected versions & sources"),
      whyScore(r),
      aff.length > 0 && [el("p", {}, el("b", {}, "Affected versions (from the vendor's CVE record)")),
        el("ul", {}, aff.map(a => el("li", {}, `${a.product.toLowerCase().startsWith((a.vendor || "").toLowerCase()) ? a.product : `${a.vendor} ${a.product}`}: ${a.versions.join(", ")}`)))],
      (rec.cwe || []).length > 0 && el("p", { class: "fix" }, el("b", {}, "Weakness: "), rec.cwe.map(c => c.name && c.name.startsWith(c.id) ? c.name : `${c.id}${c.name && c.name !== c.id ? " " + c.name : ""}`).join("; ")),
      ai.prevent && ai.prevent.length > 0 && [el("p", {}, el("b", {}, "How to prevent")), el("ul", {}, ai.prevent.map(x => el("li", {}, x)))],
      ai.what && v.summary && el("p", { class: "fix" }, el("b", {}, "Official description: "), v.summary),
      v.name && el("p", { class: "fix" }, v.name),
      v.fix_full && el("p", { class: "fix" }, el("b", {}, "CISA required action: "), v.fix_full),
      (poc.top || []).length > 0 && [el("p", {}, el("b", {}, `Public exploit code on GitHub (${poc.count}) · unverified`)),
        el("p", { class: "fix" }, "Many PoC repos are fake or contain malware aimed at researchers. Never run them outside an isolated lab."),
        el("ul", {}, poc.top.map(p => el("li", {}, ext(p.url, p.name), ` · ★${p.stars} · ${p.created}`)))],
      v.nuclei && el("p", { class: "fix" }, el("b", {}, "Nuclei template: "), ext(v.nuclei.url, v.nuclei.name || "view template")),
      el("p", {}, el("b", {}, "References")),
      el("ul", {},
        (rec.refs || []).filter(x => safeUrl(x.url)).map(x => el("li", {}, ext(x.url, host(x.url)), x.tags.length ? ` · ${x.tags.join(", ")}` : "")),
        !(rec.refs || []).length && (v.links || []).filter(safeUrl).map(u => el("li", {}, ext(u, host(u)))),
        (v.news || []).filter(n => safeUrl(n.link)).map(n => el("li", {}, ext(n.link, `${n.source}: ${n.title}`)))),
      el("p", { class: "prov" }, [
        `Sources: ${(v.sources || []).join(", ") || "—"}`,
        rec.published && `Published ${rec.published}`, rec.modified && `modified ${rec.modified}`,
        v.first_seen && `first seen here ${v.first_seen.slice(0, 10)}`,
        en.enriched_at && `enriched ${ago(en.enriched_at)}`].filter(Boolean).join(" · ")));
    return el("article", { class: "card " + r.category, id: "v-" + v.id },
      el("div", { class: "row" },
        el("span", { class: "b risk " + r.category, title: "ThreatPulse risk score (derived) — open details for the breakdown" }, `${r.category} · ${Math.round(r.score)}`),
        isWatched(v) && el("span", { class: "b star" }, "★ Your stack"),
        v.kev && el("span", { class: "b hot", title: "Confirmed exploited in the wild (CISA KEV)" }, "Exploited"),
        !v.kev && ssvc.exploitation === "active" && el("span", { class: "b hot", title: "CISA SSVC assessment" }, "Exploited (CISA SSVC)"),
        v.ransomware && el("span", { class: "b hot", title: "Used in ransomware campaigns" }, "Ransomware"),
        (poc.count > 0 || ssvc.exploitation === "poc") && el("span", { class: "b warn", title: "Public exploit code exists (unverified)" }, "Public PoC"),
        v.nuclei && el("span", { class: "b warn", title: "A public Nuclei scanner template exists" }, "Nuclei"),
        ssvc.automatable === "yes" && el("span", { class: "b", title: "CISA SSVC: exploitation can be automated" }, "Automatable"),
        v.epss >= 0.01 && el("span", { class: v.epss >= 0.5 ? "b warn" : "b", title: "Chance of exploitation in the next 30 days (FIRST EPSS)" }, `EPSS ${Math.round(v.epss * 100)}%`),
        cv && el("span", { class: "b", title: `${cv.vector || "CVSS"} · source: ${cv.source}` }, `CVSS ${cv.version === "3.x" ? "" : cv.version + " "}${cv.score}`),
        patch && el("span", { class: "b ok", title: "The CVE record links a patch" }, "Patch available"),
        dueBadge(v),
        el("span", { class: "id" }, v.id)),
      el("h4", {}, v.title),
      ai.what ? el("div", { class: "ai" },
        el("div", { class: "ai-h", title: `Written by ${ai.model || "an AI model"} from the official advisory text. Can be wrong — check the advisory.` },
          /claude/i.test(ai.model || "") ? "✦ Claude summary" : "✦ AI summary"),
        el("p", {}, ai.what),
        ai.who && el("p", { class: "who" }, el("b", {}, "At risk: "), ai.who))
        : el("p", { class: "sum" }, v.summary),
      el("p", { class: "fix" }, el("b", {}, "Fix: "), v.fix, v.date ? ` · Added ${relDay(v.date)}` : ""),
      el("div", { class: "actions" },
        advisory && ext(advisory, "Open advisory ↗", "btn"),
        patch && patch !== advisory && ext(patch, "Patch ↗", "btn"),
        el("button", { class: "btn", type: "button", onclick: () => copy(v.id, v.id) }, "Copy CVE")),
      more);
  }

  function renderVulns() {
    const all = vulnRows();
    const rows = all.slice(0, S.vLimit);
    $("list").replaceChildren(...(rows.length ? rows.map(card) : [el("div", { class: "empty" },
      S.chip === "watch" ? (watchList().length ? "Nothing on your stack right now. Good news." : "Set your stack above to use this filter.") : "Nothing matches these filters.")]));
    $("vCount").textContent = `Showing ${rows.length} of ${all.length}` + (all.length !== DATA.vulns.length ? ` (filtered from ${DATA.vulns.length})` : "");
    $("moreV").hidden = all.length <= S.vLimit;
    $("clear").hidden = S.chip === "all" && !S.q;
    $$(".chip[data-chip]").forEach(c => c.setAttribute("aria-pressed", String(c.dataset.chip === S.chip)));
    const w = watchList();
    $("stackLabel").textContent = w.length ? `Your stack: ${w.join(", ")}` : "Set your stack";
  }

  // ------------------------------------------------------------------ ransomware
  const victims = () => DATA.ransomware.filter(v => S.region === "global" || v.south_asia);

  function renderRansom() {
    const q = S.rq.toLowerCase();
    const all = victims().filter(r => (!S.rg || r.group === S.rg) &&
      (!q || `${r.victim} ${r.sector} ${r.country} ${regionName(r.country)} ${r.domain} ${r.group}`.toLowerCase().includes(q)));
    const rows = all.slice(0, S.rLimit);
    $("rCount").textContent = `${all.length} claim${all.length === 1 ? "" : "s"}${S.region === "sa" ? " in South Asia" : ""}`;
    $("moreR").hidden = all.length <= S.rLimit;
    if (!rows.length) {
      $("rlist").replaceChildren(el("div", { class: "empty" }, S.region === "sa" && !q && !S.rg
        ? "No South Asian organisations in the latest leak-site posts." : "No claims match."));
      return;
    }
    const kids = []; let lastDay = null;
    for (const r of rows) {
      if (r.date !== lastDay) {
        lastDay = r.date;
        const rel = relDay(r.date);
        kids.push(el("div", { class: "day" }, rel === "today" || rel === "yesterday" ? `${rel} · ${r.date}` : r.date || "Date unknown"));
      }
      kids.push(el("div", { class: "v" },
        el("div", {}, el("b", {}, r.victim), el("br"),
          el("small", {}, [r.sector, regionName(r.country), r.domain && r.domain !== r.victim ? host(r.domain) : ""].filter(Boolean).join(" · "))),
        el("div", { class: "r" }, el("button", { class: "linkbtn grp", type: "button", title: "Group profile", onclick: () => showGroup(r.group) }, r.group), " ",
          r.sources && r.sources.length > 1 ? el("span", { class: "b ok", title: r.sources.join(" + ") }, "2 trackers") : null)));
    }
    $("rlist").replaceChildren(el("div", { class: "list" }, kids));
  }

  function fillGroups() {
    const counts = {};
    victims().forEach(v => { counts[v.group] = (counts[v.group] || 0) + 1; });
    const sel = $("rg"), cur = S.rg;
    sel.replaceChildren(el("option", { value: "" }, "All groups"),
      ...Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([g, n]) => el("option", { value: g }, `${g} (${n})`)));
    sel.value = counts[cur] ? cur : "";
    S.rg = sel.value;
  }

  // ------------------------------------------------------------------ data breaches
  const KIND = { leak: ["b leak", "Dark-web leak"], confirmed: ["b ok", "Confirmed"], news: ["b news", "News"] };
  const breachItems = () => (DATA.breach_feed || []).filter(b => S.region === "global" || b.south_asia);

  function renderBreaches() {
    const q = S.bq.toLowerCase();
    const all = breachItems().filter(b => (S.bkind === "all" || b.kind === S.bkind) &&
      (!q || `${b.title} ${b.summary} ${b.source}`.toLowerCase().includes(q)));
    const rows = all.slice(0, S.bLimit);
    $$(".bchip").forEach(c => c.setAttribute("aria-pressed", String(c.dataset.kind === S.bkind)));
    $("bCount").textContent = `${all.length} report${all.length === 1 ? "" : "s"}${S.region === "sa" ? " mentioning South Asia" : ""} · last 30 days`;
    $("moreB").hidden = all.length <= S.bLimit;
    if (!rows.length) {
      $("blist").replaceChildren(el("div", { class: "empty" }, (DATA.breach_feed || []).length
        ? (S.region === "sa" ? "No breach reports mentioning South Asia right now." : "No reports match.")
        : "Breach feeds fill in on the next refresh."));
      return;
    }
    const kids = []; let lastDay = null;
    for (const b of rows) {
      if (b.date !== lastDay) {
        lastDay = b.date; const rel = relDay(b.date);
        kids.push(el("div", { class: "day" }, rel === "today" || rel === "yesterday" ? `${rel} · ${b.date}` : b.date || "Date unknown"));
      }
      const [cls, label] = KIND[b.kind] || ["b", b.kind];
      kids.push(el("div", { class: "v bitem" },
        el("div", {},
          el("div", { class: "row" }, el("span", { class: cls }, label),
            (b.tags || []).includes("ransomware") && el("span", { class: "b hot" }, "Ransomware"),
            (b.tags || []).includes("verified") && el("span", { class: "b ok" }, "Verified")),
          ext(b.link, b.title, "t"),
          b.summary && el("small", {}, b.summary),
          el("small", {}, [b.source, ...(b.also || [])].join(" · "))),
        el("div", { class: "r" }, b.records ? el("div", { class: "rec" }, `${fmt(b.records)}`) : null,
          b.records ? el("small", {}, b.kind === "confirmed" ? "accounts" : b.kind === "leak" ? "records claimed" : "records") : null)));
    }
    $("blist").replaceChildren(el("div", { class: "list" }, kids));
  }

  // ------------------------------------------------------------------ outages
  const STATE_LABEL = { up: "Operational", degraded: "Degraded", down: "Outage", maintenance: "Maintenance", unknown: "No data", warn: "Warning" };

  function strip(hist) {
    const n = 48, w = 6, gap = 2, H = 18;
    const s = svg("svg", { viewBox: `0 0 ${n * (w + gap) - gap} ${H}`, class: "strip", preserveAspectRatio: "none", "aria-hidden": "true" });
    const pad = n - hist.length;
    for (let i = 0; i < n; i++) {
      const h = hist[i - pad];
      const r = svg("rect", { x: i * (w + gap), y: 0, width: w, height: H, rx: 1.5, class: h ? h.s : "" });
      if (h) r.append(svg("title", {}, `${new Date(h.t).toLocaleString()} — ${STATE_LABEL[h.s] || h.s}${h.ms ? ` · ${h.ms} ms` : ""}`));
      s.append(r);
    }
    return s;
  }

  function svcTile(s) {
    return el("div", { class: "svc " + s.state },
      el("div", { class: "h" }, el("span", { class: "sdot " + s.state, "aria-hidden": "true" }), ext(s.page, s.name),
        el("span", { class: "st " + s.state }, STATE_LABEL[s.state] || s.state)),
      s.incident ? el("div", { class: "inc" }, ext(s.incident.link, s.incident.title || "View incident")) : el("div", { class: "d" }, s.detail),
      strip(s.history || []),
      el("div", { class: "f" }, el("span", {}, `${(s.history || []).length} h ago`), el("span", {}, s.uptime != null ? `${s.uptime}% up` : ""), el("span", {}, "now")));
  }

  function siteTile(s) {
    const certInDetail = /TLS/.test(s.detail || "");
    const bits = [s.code ? `HTTP ${s.code}` : null, s.ms != null ? `${s.ms} ms` : null, s.cert_days != null && !certInDetail ? `TLS cert ${s.cert_days}d left` : null].filter(Boolean).join(" · ");
    return el("div", { class: "svc " + s.state },
      el("div", { class: "h" }, el("span", { class: "sdot " + s.state, "aria-hidden": "true" }), ext(s.url, s.host),
        el("span", { class: "st " + s.state }, s.state === "up" ? "Up" : s.state === "down" ? "Down" : "Warning")),
      el("div", { class: "d" }, s.state === "up" ? bits : `${s.detail}${bits ? " · " + bits : ""}`),
      strip(s.history || []),
      el("div", { class: "f" }, el("span", {}, s.since ? `${STATE_LABEL[s.state] || s.state} since ${ago(s.since)}` : ""), el("span", {}, s.uptime != null ? `${s.uptime}% uptime` : "")));
  }

  function renderOutages() {
    const o = DATA.outages || { services: [], sites: [] };
    const bad = o.services.filter(s => s.state === "down"), meh = o.services.filter(s => s.state === "degraded");
    const sitesDown = o.sites.filter(s => s.state === "down");
    const cls = bad.length || sitesDown.length ? "bad" : meh.length ? "warn" : "ok";
    const head = sitesDown.length ? (sitesDown.length === 1 ? `Your site ${sitesDown[0].host} is down` : `${sitesDown.length} of your sites are down`)
      : bad.length ? `Major outage: ${bad.map(s => s.name).join(", ")}`
      : meh.length ? `${meh.length} service${meh.length > 1 ? "s" : ""} with issues: ${meh.map(s => s.name).join(", ")}`
      : "All major services operational";
    $("overall").replaceChildren(el("div", { class: "overall " + cls },
      el("span", { class: "sdot " + (cls === "ok" ? "up" : cls === "warn" ? "degraded" : "down"), "aria-hidden": "true" }),
      el("div", {}, head, el("small", {}, o.checked ? `Checked ${ago(o.checked)} · refreshed hourly from GitHub's servers` : "Not checked yet"))));

    $("sites").replaceChildren(o.sites.length ? el("div", { class: "grid" }, o.sites.map(siteTile)) :
      el("div", { class: "howto" }, el("b", {}, "Monitor your own websites"), " — get uptime, speed and TLS-expiry checks, plus Telegram alerts when one goes down.",
        el("ol", {},
          el("li", {}, "In your GitHub repo open Settings → Secrets and variables → Actions → Variables."),
          el("li", {}, "Add a variable named ", el("code", {}, "WATCH_SITES"), " with your sites, comma separated, e.g. ", el("code", {}, "mysite.lk, shop.example.com")),
          el("li", {}, "Results appear here after the next hourly run (or run the workflow now)."))));

    const cats = {};
    o.services.forEach(s => (cats[s.cat] = cats[s.cat] || []).push(s));
    const rank = { down: 0, degraded: 1, maintenance: 2, unknown: 4, up: 3 };
    const CAT_ORDER = ["Security tools", "Microsoft", "Cloud & hosting", "Work & collaboration", "Developer", "Social & AI"];
    const catRank = c => (CAT_ORDER.indexOf(c) + 1) || 99;
    $("services").replaceChildren(...Object.entries(cats).sort((a, b) => catRank(a[0]) - catRank(b[0])).map(([c, list]) => [
      el("h3", { class: "sub" }, c),
      el("div", { class: "grid" }, list.sort((a, b) => rank[a.state] - rank[b.state]).map(svcTile))]).flat());
  }

  // ------------------------------------------------------------------ IOCs
  let IOCS = null, iocLoading = null;
  const IOC_TYPES = { url: "URL", domain: "Domain", ipv4: "IPv4", "ipv4:port": "IP:port", ipv6: "IPv6", "ipv6:port": "IPv6:port", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" };
  const refang = q => q.trim().replace(/^hxxp/i, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":").toLowerCase();
  function loadIocs() {
    if (IOCS || iocLoading) return iocLoading;
    iocLoading = fetch("data/iocs.json", { cache: "no-cache" }).then(r => r.ok ? r.json() : { iocs: [] })
      .then(j => { IOCS = Array.isArray(j.iocs) ? j.iocs : []; IOCS.days = j.days || 7; renderIntel(); })
      .catch(() => { IOCS = []; renderIntel(); });
    return iocLoading;
  }
  function iocHost(v, t) {
    if (t === "url") { try { return new URL(v).hostname; } catch { return ""; } }
    if (t.endsWith(":port")) return v.replace(/:\d+$/, "");
    return v;
  }
  function lookups(i) {
    const h = iocHost(i.v, i.t), enc = encodeURIComponent;
    const isIp = /^ipv/.test(i.t), isHash = /^(md5|sha1|sha256)$/.test(i.t);
    const L = [];
    if (isHash) L.push(["VirusTotal", `https://www.virustotal.com/gui/file/${enc(i.v)}`], ["MalwareBazaar", `https://bazaar.abuse.ch/browse.php?search=${enc((i.t === "sha256" ? "sha256:" : i.t + ":") + i.v)}`]);
    else if (isIp) L.push(["VirusTotal", `https://www.virustotal.com/gui/ip-address/${enc(h)}`], ["AbuseIPDB", `https://www.abuseipdb.com/check/${enc(h)}`], ["OTX", `https://otx.alienvault.com/indicator/ip/${enc(h)}`]);
    else L.push(["VirusTotal", `https://www.virustotal.com/gui/domain/${enc(h)}`], ["OTX", `https://otx.alienvault.com/indicator/domain/${enc(h)}`], ["URLhaus", `https://urlhaus.abuse.ch/browse.php?search=${enc(h)}`]);
    if (safeUrl(i.ref)) L.unshift(["Source report", i.ref]);
    return L;
  }
  function iocRow(i) {
    return el("div", { class: "v ioc" },
      el("div", {},
        el("div", { class: "mono" }, defang(i.v)),
        el("small", {}, [IOC_TYPES[i.t] || i.t, i.threat && i.threat.replace(/_/g, " "), i.status, i.cc && regionName(i.cc), i.asname && `AS${i.asn} ${i.asname}`].filter(Boolean).join(" · ")),
        el("small", {}, `Seen ${i.fs ? i.fs.slice(0, 16).replace("T", " ") : "?"} → ${i.ls ? i.ls.slice(0, 16).replace("T", " ") : "?"} UTC · ${i.src.join(" + ")}`),
        el("details", { class: "lk" }, el("summary", {}, "Look up"),
          el("p", { class: "fix" }, "Opens a third-party site in a new tab. Nothing is sent until you click."),
          el("div", { class: "actions" }, lookups(i).map(([n, u]) => ext(u, n + " ↗", "btn"))))),
      el("div", { class: "r" }, el("b", {}, i.m), el("br"),
        el("small", { title: i.src.length > 1 ? "Reported by more than one feed (+10)" : "Source confidence" }, `${i.c}% confidence`), " ",
        el("button", { class: "linkbtn", type: "button", onclick: () => copy(defang(i.v), "defanged indicator") }, "copy")));
  }
  function iocSearch(q, type) {
    const n = refang(q);
    if (!IOCS) return [];
    let rows = IOCS.filter(i => !type || i.t === type);
    if (!n) return rows;
    const host = (() => { try { return /^https?:\/\//.test(n) ? new URL(n).hostname : n.replace(/:\d+$/, ""); } catch { return n; } })();
    const exact = [], related = [];
    for (const i of rows) {
      const v = i.v.toLowerCase();
      if (v === n || i.md5 === n || i.sha1 === n || (!/^https?:/.test(n) && iocHost(v, i.t) === host) || (/^https?:/.test(n) && i.t !== "url" && iocHost(v, i.t) === host)) exact.push(i);
      else if (n.length >= 3 && (v.includes(n) || (host.length >= 4 && iocHost(v, i.t) === host) || i.m.toLowerCase().includes(n) || (i.tags || []).some(t => t.toLowerCase() === n))) related.push(i);
    }
    return exact.concat(related);
  }
  function renderIntel() {
    const kids = [];
    const q = ($("iq") && $("iq").value) || "", type = ($("it") && $("it").value) || "";
    const st = DATA.stats || {};
    kids.push(el("p", { class: "note" }, el("b", {}, "Defanged."), ` ${st.iocs_total || 0} indicators seen in the last ${(IOCS && IOCS.days) || 7} days from ThreatFox, URLhaus, MalwareBazaar and Feodo Tracker, ${st.iocs_24h || 0} new in 24 h. Indicators expire after 7 days without a sighting. ThreatPulse never visits them.`));
    if (!IOCS) { loadIocs(); kids.push(el("div", { class: "sk" }), el("div", { class: "sk" })); }
    else {
      const all = iocSearch(q, type);
      const nq = refang(q), hq = (() => { try { return /^https?:\/\//.test(nq) ? new URL(nq).hostname : nq.replace(/:\d+$/, ""); } catch { return nq; } })();
      const exact = nq && all.length && (all[0].v.toLowerCase() === nq || all[0].md5 === nq || all[0].sha1 === nq || iocHost(all[0].v.toLowerCase(), all[0].t) === hq);
      kids.push(el("div", { class: "meta" }, el("span", { "aria-live": "polite" },
        !q ? `Newest ${Math.min(50, all.length)} of ${all.length}` : exact ? "Match found — this indicator is known malicious" : all.length ? `No exact match · ${all.length} related` : "Not in ThreatPulse's feeds (that is not proof it's safe)")));
      kids.push(all.length ? el("div", { class: "list" }, all.slice(0, 50).map(iocRow)) : el("div", { class: "empty" }, IOCS.length ? "Nothing found." : "Indicators appear after the next refresh."));
    }
    const news = DATA.news.filter(n => safeUrl(n.link) && (S.region === "global" || n.south_asia));
    kids.push(el("h3", { class: "sub" }, S.region === "sa" ? "South Asia headlines" : "Headlines"));
    kids.push(news.length ? el("div", { class: "list" }, news.slice(0, 15).map(n => el("div", { class: "v" },
      el("div", {}, ext(n.link, n.title)), el("div", { class: "r" }, el("small", {}, n.source)))))
      : el("div", { class: "empty" }, "No matching headlines right now."));
    $("intel").replaceChildren(...kids);
  }

  // ------------------------------------------------------------------ threat actors
  let GROUPS = null, ACTORS = null, actLoading = null;
  const A = { view: "ransom", q: "", sa: false, limit: 20 };
  const TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];
  const tname = t => t.replace(/-/g, " ").replace(/\b\w/g, c => c.toUpperCase()).replace("And", "and");
  function loadActors() {
    if (actLoading) return actLoading;
    const j = u => fetch(u, { cache: "no-cache" }).then(r => r.ok ? r.json() : null).catch(() => null);
    actLoading = Promise.all([j("data/groups.json"), j("data/actors.json")]).then(([g, a]) => {
      GROUPS = (g && Array.isArray(g.groups)) ? g.groups : [];
      ACTORS = a && Array.isArray(a.groups) ? a : { groups: [], techniques: {}, software: {} };
      renderActors();
    });
    return actLoading;
  }
  function spark(daily, days = 30) {
    const W = 150, H = 28, end = today(), vals = [];
    for (let i = days - 1; i >= 0; i--) vals.push((daily || {})[new Date(end - i * DAY).toISOString().slice(0, 10)] || 0);
    const max = Math.max(1, ...vals), bw = W / days;
    const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "spark", role: "img", "aria-label": `Claims per day, last ${days} days` });
    vals.forEach((v, i) => { if (v) g.append(svg("rect", { x: i * bw, y: H - (v / max) * H, width: Math.max(1, bw - 1), height: (v / max) * H, rx: 1 })); });
    return g;
  }
  function tacticBars(ids) {
    const c = {};
    ids.forEach(id => ((ACTORS.techniques[id] || [null, []])[1] || []).forEach(t => { c[t] = (c[t] || 0) + 1; }));
    const max = Math.max(1, ...Object.values(c));
    return el("div", {}, TACTICS.filter(t => c[t]).map(t => el("div", { class: "hbar" }, el("span", {}, tname(t)),
      svg("svg", { viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true" }, svg("rect", { x: 0, y: 0, height: 10, rx: 2, width: Math.max(2, (c[t] / max) * 100) })),
      el("span", { class: "c" }, c[t]))));
  }
  function groupCard(g) {
    const byTactic = {};
    (g.ttps || []).forEach(t => (byTactic[t.tactic] = byTactic[t.tactic] || []).push(t));
    const since = Object.keys(g.daily || {})[0];
    return el("article", { class: "card actor", id: "g-" + g.name },
      el("div", { class: "row" },
        el("span", { class: g.claims_7d ? "b hot" : "b" }, `${g.claims_7d} claims · 7 d`),
        el("span", { class: "b" }, `${g.claims_30d} · 30 d`),
        g.south_asia_claims > 0 && el("span", { class: "b warn" }, `${g.south_asia_claims} South Asia`),
        (g.attack || []).map(a => ext(a.url, `ATT&CK ${a.id}`, "b ok link")),
        el("span", { class: "id" }, `last claim ${relDay(g.last_claim)}`)),
      el("div", { class: "ghead" }, el("h4", {}, g.name), spark(g.daily)),
      g.description ? el("p", { class: "sum" }, g.description) : el("p", { class: "sum muted" }, "No public profile yet."),
      el("p", { class: "fix" }, [
        Object.keys(g.sectors || {}).length && `Sectors: ${Object.entries(g.sectors).map(([k, v]) => `${k} (${v})`).join(", ")}`,
        Object.keys(g.countries || {}).length && `Countries: ${Object.entries(g.countries).map(([k, v]) => `${regionName(k)} (${v})`).join(", ")}`,
      ].filter(Boolean).join(" · ") || ""),
      el("details", { class: "more" }, el("summary", {}, `Tactics & tools${(g.ttps || []).length ? ` · ${g.ttps.length} techniques` : ""}`),
        Object.keys(byTactic).length ? Object.entries(byTactic).map(([tac, list]) => [el("p", {}, el("b", {}, tac)),
          el("ul", {}, list.map(t => el("li", {}, ext(`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`, `${t.id} ${t.name}`), t.detail ? ` — ${t.detail}` : "")))])
          : el("p", { class: "fix" }, "No documented techniques in the public profile."),
        Object.keys(g.tools || {}).length > 0 && [el("p", {}, el("b", {}, "Tools reported")),
          el("ul", {}, Object.entries(g.tools).map(([k, v]) => el("li", {}, `${k}: ${v.join(", ")}`)))],
        (g.attack || []).map(a => el("p", { class: "fix" }, el("b", {}, `ATT&CK ${a.kind} ${a.id} (${a.name}): `), a.evidence,
          a.groups && a.groups.length ? `. ATT&CK documents its use by ${a.groups.join(", ")}.` : ".")),
        el("p", { class: "prov" }, [`Claims counted from leak-site trackers${since ? ` since ${since}` : ""}; they are criminals' claims, not confirmed breaches.`,
          g.profile_url && "Profile: ransomware.live."].filter(Boolean).join(" ")),
        g.profile_url && el("div", { class: "actions" }, ext(g.profile_url, "ransomware.live profile ↗", "btn"))));
  }
  function aptCard(a) {
    const soft = a.software.map(id => ACTORS.software[id]).filter(Boolean);
    return el("article", { class: "card actor", id: "a-" + a.id },
      el("div", { class: "row" }, ext(a.url, a.id, "b ok link"),
        a.south_asia.length > 0 && el("span", { class: "b warn", title: "Countries named in ATT&CK's description" }, `Mentions ${a.south_asia.join(", ")}`),
        el("span", { class: "b" }, `${a.techniques.length} techniques`), el("span", { class: "b" }, `${soft.length} software`),
        el("span", { class: "id" }, `updated ${a.modified}`)),
      el("h4", {}, a.name), a.aliases.length > 0 && el("p", { class: "fix" }, `Also known as ${a.aliases.join(", ")}`),
      el("p", { class: "sum" }, a.description),
      el("details", { class: "more" }, el("summary", {}, "Techniques by tactic & software"),
        tacticBars(a.techniques),
        soft.length > 0 && [el("p", {}, el("b", {}, "Software")), el("p", { class: "fix" }, soft.map((x, i) => [i ? ", " : "", ext(x.url, x.name)]))],
        el("p", {}, el("b", {}, "Techniques")),
        el("p", { class: "fix mono" }, a.techniques.map((t, i) => [i ? " · " : "", ext(`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`, `${t} ${(ACTORS.techniques[t] || [""])[0]}`)])),
        el("p", { class: "prov" }, `Source: MITRE ATT&CK v${ACTORS.version || "?"}, ${a.refs} cited references. Attribution is ATT&CK's, not ThreatPulse's.`)));
  }
  function renderActors() {
    $$(".aseg button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.view === A.view)));
    $("asa").setAttribute("aria-pressed", String(A.sa || S.region === "sa"));
    if (!GROUPS) { loadActors(); $("alist").replaceChildren(el("div", { class: "sk" }), el("div", { class: "sk" })); return; }
    const q = A.q.toLowerCase(), sa = A.sa || S.region === "sa";
    let rows, total;
    if (A.view === "ransom") {
      rows = GROUPS.filter(g => (!sa || g.south_asia_claims) && (!q || `${g.name} ${g.description} ${Object.keys(g.sectors || {}).join(" ")} ${(g.ttps || []).map(t => t.id).join(" ")} ${Object.values(g.tools || {}).flat().join(" ")}`.toLowerCase().includes(q)));
      $("anote").textContent = "Ransomware groups with leak-site claims in the last 30 days, busiest first. Claims are allegations.";
    } else {
      rows = ACTORS.groups.filter(a => (!sa || a.south_asia.length) && (!q || [a.id, a.name, ...a.aliases, ...a.techniques,
        ...a.software.map(id => (ACTORS.software[id] || {}).name || "")].join(" ").toLowerCase().includes(q)));
      $("anote").textContent = `MITRE ATT&CK v${ACTORS.version || "?"} groups, most recently updated first. Search by name, alias, technique (e.g. T1566) or tool.`;
    }
    total = rows.length;
    $("acount").textContent = `${Math.min(A.limit, total)} of ${total}${sa ? " · South Asia" : ""}`;
    $("moreA").hidden = total <= A.limit;
    $("alist").replaceChildren(...(total ? rows.slice(0, A.limit).map(A.view === "ransom" ? groupCard : aptCard)
      : [el("div", { class: "empty" }, (A.view === "ransom" ? GROUPS : ACTORS.groups).length ? "Nothing matches." : "Profiles appear after the next refresh.")]));
  }
  function showGroup(name) {
    A.view = "ransom"; A.q = name; $("aq").value = name; A.limit = 20;
    location.hash = "#actors"; show("actors"); renderActors();
  }

  // ------------------------------------------------------------------ connections (correlation graph)
  let GRAPH = null, grLoading = null, gSel = null;
  const NT = { cve: ["Vulnerability", "#ff4d4f"], ransomware: ["Ransomware group", "#f5a524"], actor: ["ATT&CK group", "#a78bfa"],
    software: ["ATT&CK software", "#60a5fa"], technique: ["Technique", "#22c55e"], malware: ["Malware family (IOCs)", "#f472b6"], country: ["Country", "#94a3b8"] };
  function loadGraph() {
    if (grLoading) return grLoading;
    grLoading = fetch("data/graph.json", { cache: "no-cache" }).then(r => r.ok ? r.json() : null).catch(() => null).then(j => {
      GRAPH = { nodes: {}, adj: {} };
      for (const n of (j && j.nodes) || []) GRAPH.nodes[n.id] = n;
      for (const e of (j && j.edges) || []) {
        (GRAPH.adj[e[0]] = GRAPH.adj[e[0]] || []).push({ other: e[1], out: true, e });
        (GRAPH.adj[e[1]] = GRAPH.adj[e[1]] || []).push({ other: e[0], out: false, e });
      }
      renderGraph();
    });
    return grLoading;
  }
  const nlabel = n => n.type === "country" ? regionName(n.label) : n.type === "technique" && n.name ? `${n.label} ${n.name}` : n.label;
  function nodeLink(n) {
    const r = n.ref || n.label;
    return n.type === "cve" ? ["NVD", `https://nvd.nist.gov/vuln/detail/${n.label}`]
      : n.type === "actor" ? ["ATT&CK", `https://attack.mitre.org/groups/${r}/`]
      : n.type === "software" ? ["ATT&CK", `https://attack.mitre.org/software/${r}/`]
      : n.type === "technique" ? ["ATT&CK", `https://attack.mitre.org/techniques/${n.label.replace(".", "/")}/`] : null;
  }
  function ego(id, links) {
    const W = 640, H = 400, cx = W / 2, cy = H / 2, R = 150;
    const ORDER = { cve: 0, actor: 1, software: 2, ransomware: 3, malware: 4, country: 5, technique: 6 };
    const shown = links.slice().sort((a, b) => (ORDER[(GRAPH.nodes[a.other] || {}).type] ?? 9) - (ORDER[(GRAPH.nodes[b.other] || {}).type] ?? 9)).slice(0, 20);
    const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "ego", role: "img", "aria-label": "Connections of the selected item" });
    shown.forEach((l, i) => {
      const a = ((i + 0.5) / shown.length) * Math.PI * 2 - Math.PI / 2, x = cx + R * 1.15 * Math.cos(a), y = cy + R * 1.05 * Math.sin(a);
      const n = GRAPH.nodes[l.other] || { label: l.other, type: "" };
      g.append(svg("line", { x1: cx, y1: cy, x2: x, y2: y, class: l.e[4] >= 90 ? "strong" : "weak" }));
      const grp = svg("g", { class: "en", tabindex: "0", role: "button", "aria-label": nlabel(n) });
      const vert = Math.abs(Math.cos(a)) < 0.25;
      grp.append(svg("circle", { cx: x, cy: y, r: 7, fill: (NT[n.type] || ["", "#888"])[1] }),
        svg("text", { x: vert ? x : x + (Math.cos(a) >= 0 ? 11 : -11), y: vert ? (Math.sin(a) < 0 ? y - 11 : y + 19) : y + 4,
          "text-anchor": vert ? "middle" : Math.cos(a) >= 0 ? "start" : "end" }, nlabel(n).slice(0, 24)),
        svg("title", {}, `${l.e[2]} · ${l.e[3]}${l.e[5] ? " — " + l.e[5] : ""}`));
      grp.addEventListener("click", () => selectNode(l.other));
      grp.addEventListener("keydown", ev => { if (ev.key === "Enter") selectNode(l.other); });
      g.append(grp);
    });
    const n = GRAPH.nodes[id];
    g.append(svg("circle", { cx, cy, r: 11, fill: (NT[n.type] || ["", "#888"])[1] }),
      svg("text", { x: cx, y: cy + 28, "text-anchor": "middle", class: "center" }, nlabel(n).slice(0, 34)));
    if (links.length > shown.length) g.append(svg("text", { x: W, y: H - 4, "text-anchor": "end" }, `showing 20 of ${links.length}; all are listed below`));
    return g;
  }
  function selectNode(id) { gSel = id; $("gq").value = ""; renderGraph(); $("p-graph").scrollIntoView({ block: "start" }); }
  function renderGraph() {
    const box = $("glist");
    if (!GRAPH) { loadGraph(); box.replaceChildren(el("div", { class: "sk" })); return; }
    const q = ($("gq").value || "").trim().toLowerCase();
    const kids = [];
    if (q.length >= 2) {
      const hits = Object.values(GRAPH.nodes).filter(n => `${n.label} ${n.name || ""} ${n.title || ""} ${n.type === "country" ? regionName(n.label) : ""}`.toLowerCase().includes(q))
        .sort((a, b) => (GRAPH.adj[b.id] || []).length - (GRAPH.adj[a.id] || []).length).slice(0, 30);
      kids.push(hits.length ? el("div", { class: "list" }, hits.map(n => el("div", { class: "v" },
        el("div", {}, el("button", { class: "linkbtn grp", type: "button", onclick: () => selectNode(n.id) }, nlabel(n)), el("small", {}, [NT[n.type] ? NT[n.type][0] : n.type, n.title].filter(Boolean).join(" · "))),
        el("div", { class: "r" }, el("small", {}, `${(GRAPH.adj[n.id] || []).length} links`)))))
        : el("div", { class: "empty" }, "No matching item in the graph."));
    } else if (gSel && GRAPH.nodes[gSel]) {
      const n = GRAPH.nodes[gSel], links = (GRAPH.adj[gSel] || []).slice().sort((a, b) => b.e[4] - a.e[4]);
      const lk = nodeLink(n);
      kids.push(el("div", { class: "card actor" },
        el("div", { class: "row" }, el("span", { class: "b", style: null }, NT[n.type] ? NT[n.type][0] : n.type),
          n.kev && el("span", { class: "b hot" }, "CISA KEV"), n.risk && el("span", { class: "b risk " + n.risk }, n.risk),
          n.iocs && el("span", { class: "b" }, `${n.iocs} indicators`), n.claims_30d && el("span", { class: "b" }, `${n.claims_30d} claims · 30 d`),
          el("span", { class: "id" }, `${links.length} connection${links.length === 1 ? "" : "s"}`)),
        el("h4", {}, nlabel(n)), n.title && el("p", { class: "fix" }, n.title),
        el("div", { class: "actions" }, lk && ext(lk[1], `${lk[0]} ↗`, "btn"),
          n.on_site && el("button", { class: "btn", type: "button", onclick: () => jumpTo(n.label) }, "Open vulnerability card"),
          n.type === "ransomware" && el("button", { class: "btn", type: "button", onclick: () => showGroup(n.label) }, "Group profile"),
          n.type === "malware" && el("button", { class: "btn", type: "button", onclick: () => { location.hash = "#intel"; show("intel"); $("iq").value = n.label; renderIntel(); } }, "Search indicators"),
          el("button", { class: "btn", type: "button", onclick: () => { gSel = null; renderGraph(); } }, "Back to overview")),
        ego(gSel, links),
        el("div", { class: "legend" }, Object.entries(NT).map(([, [l, c]]) => el("span", {}, el("i", { style: null, class: "dotc", "data-c": c }), l))),
        el("table", { class: "tbl" }, el("thead", {}, el("tr", {}, ["Connected to", "Relation", "Source", "Evidence"].map(h => el("th", { scope: "col" }, h)))),
          el("tbody", {}, links.map(l => { const o = GRAPH.nodes[l.other] || { label: l.other };
            return el("tr", {}, el("td", {}, el("button", { class: "linkbtn grp", type: "button", onclick: () => selectNode(l.other) }, nlabel(o))),
              el("td", {}, l.out ? l.e[2] : `← ${l.e[2]}`),
              el("td", {}, el("span", { class: l.e[4] >= 90 ? "b ok" : "b warn", title: l.e[4] >= 90 ? "Stated by the source" : "Name match or claim data: weaker" }, l.e[3])),
              el("td", {}, l.e[5] || "")); })))));
      // colour legend dots via SVG (CSP forbids inline styles)
      kids[kids.length - 1].querySelectorAll(".dotc").forEach(i => { const c = i.dataset.c; const sv = svg("svg", { viewBox: "0 0 10 10", class: "dotsvg" }, svg("circle", { cx: 5, cy: 5, r: 5, fill: c })); i.replaceWith(sv); });
    } else {
      const top = DATA.correlations || [];
      kids.push(el("h3", { class: "sub" }, "Strongest connections"),
        el("p", { class: "note" }, "Vulnerabilities and malware linked by two or more independent sources, or to a named group. Every link shows its evidence; ThreatPulse never infers attribution."));
      kids.push(top.length ? el("div", { class: "list" }, top.map(c => el("div", { class: "v" },
        el("div", {}, el("button", { class: "linkbtn grp", type: "button", onclick: () => selectNode(c.id) }, c.label), c.title && ` · ${c.title}`,
          el("small", {}, `Sources: ${c.sources.join(", ")}`)),
        el("div", { class: "r" }, c.actors.length ? el("small", {}, c.actors.join(", ")) : null))))
        : el("div", { class: "empty" }, "Connections appear after the next refresh."));
    }
    box.replaceChildren(...kids);
  }

  // ------------------------------------------------------------------ exposure check
  function renderExposure() {
    const raw = ($("xq").value || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/\/.*$/, "");
    const box = $("xres");
    if (raw.length < 3) { box.replaceChildren(); return; }
    const stem = raw.replace(/\.[a-z.]+$/, "");
    const hit = t => { t = String(t || "").toLowerCase(); return t.includes(raw) || (stem.length >= 4 && t.includes(stem)); };
    const claims = DATA.ransomware.filter(v => hit(v.victim) || hit(v.domain));
    const reports = (DATA.breach_feed || []).filter(b => hit(b.title) || hit(b.summary));
    const hibp = (DATA.breaches || []).filter(b => hit(b.domain) || hit(b.title));
    const kids = [el("p", { class: "meta" }, claims.length + reports.length + hibp.length
      ? `Found ${claims.length} leak-site claim${claims.length === 1 ? "" : "s"}, ${reports.length} report${reports.length === 1 ? "" : "s"}, ${hibp.length} confirmed breach${hibp.length === 1 ? "" : "es"} mentioning "${raw}".`
      : `Nothing mentioning "${raw}" in the current ransomware claims, breach reports or recent Have I Been Pwned breaches. That covers only what ThreatPulse holds now, not proof of no exposure.`)];
    const list = [];
    claims.forEach(v => list.push(el("div", { class: "v" }, el("div", {}, el("span", { class: "b hot" }, "Ransomware claim"), " ", el("b", {}, v.victim),
      el("small", {}, [v.date, regionName(v.country), v.sector].filter(Boolean).join(" · "))),
      el("div", { class: "r" }, el("button", { class: "linkbtn", type: "button", onclick: () => showGroup(v.group) }, v.group)))));
    reports.forEach(b => list.push(el("div", { class: "v" }, el("div", {}, el("span", { class: (KIND[b.kind] || ["b"])[0] }, (KIND[b.kind] || [0, b.kind])[1]), " ",
      ext(b.link, b.title), el("small", {}, `${b.date || ""} · ${b.source}`)))));
    hibp.forEach(b => list.push(el("div", { class: "v" }, el("div", {}, el("span", { class: "b ok" }, "Confirmed (HIBP)"), " ", safeUrl(b.link) ? ext(b.link, b.title) : el("b", {}, b.title),
      el("small", {}, [b.domain, b.breach_date && `breached ${b.breach_date}`, b.count && `${fmt(b.count)} accounts`].filter(Boolean).join(" · "))))));
    if (list.length) kids.push(el("div", { class: "list" }, list));
    if (/\.[a-z]{2,}$/.test(raw)) kids.push(el("p", { class: "fix" }, "Check whether staff emails at this domain are in known breaches (free, needs domain verification): ",
      ext("https://haveibeenpwned.com/DomainSearch", "Have I Been Pwned domain search ↗")));
    box.replaceChildren(...kids);
  }

  // ------------------------------------------------------------------ briefing
  let BRIEF = null, brLoading = null;
  const B = { kind: "daily", idx: 0 };
  function loadBriefings() {
    if (brLoading) return brLoading;
    brLoading = fetch("data/briefings.json", { cache: "no-cache" }).then(r => r.ok ? r.json() : null).catch(() => null)
      .then(j => { BRIEF = j || { daily: [], weekly: [] }; renderBriefing(); });
    return brLoading;
  }
  function briefVulnRows(list) {
    return el("div", { class: "list" }, list.map(v => el("div", { class: "v" },
      el("div", {}, el("button", { class: "linkbtn grp", type: "button", onclick: () => jumpTo(v.id) }, v.title),
        el("small", {}, [v.id, v.kev && "exploited", v.ransomware && "ransomware", v.due && `CISA deadline ${v.due}`].filter(Boolean).join(" · "))),
      el("div", { class: "r" }, el("span", { class: "b risk " + (v.risk || "Informational") }, `${v.risk || "?"} · ${Math.round(v.score || 0)}`)))));
  }
  const pairList = (rows, fmt) => rows.length ? el("div", {}, rows.map(([k, n]) => el("div", { class: "hbar" }, el("span", {}, fmt ? fmt(k) : k), el("span", { class: "c" }, n)))) : el("p", { class: "fix" }, "None.");
  function renderBriefing() {
    $$(".bseg button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.kind === B.kind)));
    const box = $("brlist");
    if (!BRIEF) { loadBriefings(); box.replaceChildren(el("div", { class: "sk" }), el("div", { class: "sk" })); return; }
    const arr = BRIEF[B.kind] || [];
    const sel = $("bdate");
    sel.replaceChildren(...arr.map((b, i) => el("option", { value: String(i) }, B.kind === "daily" ? b.date : `${b.week} (to ${b.date})`)));
    sel.value = String(Math.min(B.idx, Math.max(0, arr.length - 1)));
    const b = arr[Number(sel.value) || 0];
    if (!b) { box.replaceChildren(el("div", { class: "empty" }, "The first briefing appears after the next refresh.")); return; }
    const c = b.counts || {};
    const stat = (n, label, cls) => el("div", { class: "bstat " + (cls || "") }, el("b", {}, (n ?? 0).toLocaleString()), el("span", {}, label));
    const sec = (title, body) => el("section", { class: "bsec" }, el("h3", { class: "sub" }, title), body);
    const cmp = b.compare;
    box.replaceChildren(
      el("div", { class: "brief" },
        el("div", { class: "bhead" },
          el("div", {}, el("div", { class: "k" }, b.type === "daily" ? "Daily briefing" : `Weekly briefing · ${b.week}`),
            el("h3", {}, b.type === "daily" ? `What changed in the last 24 hours` : "What happened this week"),
            el("small", {}, `As of ${new Date(b.as_of).toLocaleString()} · built from the feeds on this site, no AI`)),
          el("div", { class: "actions" },
            el("button", { class: "btn", type: "button", onclick: () => copy(b.text || "", "briefing") }, "Copy as text"),
            el("button", { class: "btn", type: "button", onclick: () => window.print() }, "Print / PDF"))),
        el("div", { class: "bstats" },
          stat(c.kev_new, "newly exploited", c.kev_new ? "hot" : ""), stat(c.critical_high_new, "new Critical/High"),
          stat(c.claims, "ransomware claims", "warn"), stat(c.claims_south_asia, "South Asia claims"),
          stat(c.breach_reports, "breach reports"), stat(c.iocs_new, "new indicators"), stat(c.outages_now, "services with issues", c.outages_now ? "warn" : "")),
        el("div", { class: "takeaways" }, el("div", { class: "k" }, "Key takeaways"), el("ul", {}, (b.takeaways || []).map(t => el("li", {}, t)))),
        el("div", { class: "bgrid" },
          sec("Patch first: newly exploited", b.exploited.length ? briefVulnRows(b.exploited) : el("p", { class: "fix" }, "No new CISA KEV additions in this period.")),
          sec("New Critical/High, not yet exploited", b.new_risky.length ? briefVulnRows(b.new_risky) : el("p", { class: "fix" }, "None in this period.")),
          sec("Most active ransomware groups", pairList(b.top_groups)),
          sec("Most targeted sectors", pairList(b.top_sectors)),
          sec("Countries most claimed", pairList(b.top_countries, regionName)),
          sec("South Asia", b.south_asia_claims.length ? el("div", { class: "list" }, b.south_asia_claims.map(x => el("div", { class: "v" },
            el("div", {}, el("b", {}, x.victim), el("small", {}, `${regionName(x.country)} · ${x.date}`)),
            el("div", { class: "r" }, el("button", { class: "linkbtn grp", type: "button", onclick: () => showGroup(x.group) }, x.group)))))
            : el("p", { class: "fix" }, "No claims against South Asian organisations in this period.")),
          sec("Breach and leak reports", b.breaches.length ? el("div", { class: "list" }, b.breaches.map(x => el("div", { class: "v" },
            el("div", {}, safeUrl(x.link) ? ext(x.link, x.title) : x.title, el("small", {}, `${(KIND[x.kind] || [0, x.kind])[1]} · ${x.source} · ${x.date}`)))))
            : el("p", { class: "fix" }, "None in this period.")),
          sec("Malware families with new indicators", pairList(b.families)),
          b.rising_groups && sec("Rising groups (7 days vs the 7 before)", b.rising_groups.length ? pairList(b.rising_groups.map(r => [r.group, `${r.last_7d} (${r.change >= 0 ? "+" : ""}${r.change})`])) : el("p", { class: "fix" }, "Needs two weeks of history.")),
          b.connections && sec("Strongest connections", b.connections.length ? el("div", { class: "list" }, b.connections.map(x => el("div", { class: "v" },
            el("div", {}, el("b", {}, x.label), x.title && ` · ${x.title}`, el("small", {}, `Sources: ${x.sources.join(", ")}${x.actors.length ? " · " + x.actors.join(", ") : ""}`)))))
            : el("p", { class: "fix" }, "None yet.")),
          cmp && sec("Compared with the week before", el("div", {}, [["claims", "Ransomware claims"], ["kev_new", "Exploited vulnerabilities"], ["iocs_new", "New indicators"]].map(([k, l]) =>
            el("div", { class: "hbar" }, el("span", {}, l), el("span", { class: "c" }, `${cmp.this[k] ?? 0} vs ${cmp.prev[k] ?? 0}`))))),
          b.outages.length > 0 && sec("Services with issues", el("div", { class: "list" }, b.outages.map(o => el("div", { class: "v" }, el("div", {}, el("b", {}, o.name), el("small", {}, o.detail || o.status))))))),
        b.sources_failed && b.sources_failed.length > 0 && el("p", { class: "note" }, `Feeds that failed on the last run: ${b.sources_failed.join(", ")}. Their sections may be incomplete.`)));
  }

  // ------------------------------------------------------------------ watchlist
  const LAST_KEY = "tp-watch-seen";
  let lastSeen = store.get(LAST_KEY) || "";
  function wlMatches() {
    const out = [];
    const has = t => WL[t].length > 0;
    const vend = watchList();
    for (const v of DATA.vulns) {
      const hay = `${v.vendor} ${v.product} ${v.title}`.toLowerCase(), why = [];
      vend.forEach(w => hay.includes(w) && why.push(`vendor "${w}"`));
      WL.cve.forEach(w => w === v.id && why.push(w));
      WL.keyword.forEach(w => hay.includes(w) && why.push(`keyword "${w}"`));
      if (why.length) out.push({ kind: "vuln", when: v.first_seen || v.date, why, v });
    }
    if (has("group") || has("country") || has("sector") || has("domain") || has("keyword")) for (const c of DATA.ransomware) {
      const vic = `${c.victim} ${c.domain || ""}`.toLowerCase(), why = [];
      WL.group.forEach(w => w === c.group.toLowerCase() && why.push(`group "${w}"`));
      WL.country.forEach(w => w === (c.country || "").toUpperCase() && why.push(regionName(w)));
      WL.sector.forEach(w => (c.sector || "").toLowerCase().includes(w) && why.push(`sector "${w}"`));
      WL.domain.forEach(w => vic.includes(w) && why.push(`company "${w}"`));
      WL.keyword.forEach(w => vic.includes(w) && why.push(`keyword "${w}"`));
      if (why.length) out.push({ kind: "claim", when: c.date, why, c });
    }
    if (has("domain") || has("keyword") || has("group")) for (const b of [...(DATA.breach_feed || []), ...(DATA.news || [])]) {
      const hay = `${b.title} ${b.summary || ""}`.toLowerCase(), why = [];
      [...WL.domain, ...WL.keyword, ...WL.group].forEach(w => hay.includes(w) && why.push(`"${w}"`));
      if (why.length) out.push({ kind: "report", when: b.date, why, b });
    }
    const norm = w => { const t = Date.parse(w); return isNaN(t) ? "" : new Date(t).toISOString(); };
    out.forEach(m => { m.iso = norm(m.when); m.isNew = !!lastSeen && m.iso > lastSeen; });
    return out.sort((a, b) => (b.isNew - a.isNew) || b.iso.localeCompare(a.iso));
  }
  function renderWatchCount() {
    if (!DATA) return;
    const n = wlMatches().filter(m => m.isNew).length, c = $("cWatch");
    c.textContent = n || ""; c.className = n ? "count hot" : "count"; c.title = n ? "New matches since your last visit to this tab" : "";
  }
  function renderWatch() {
    const entries = Object.entries(WL).flatMap(([t, list]) => (t === "vendor" ? watchList() : list).map(v => [t, v]));
    $("wlchips").replaceChildren(...(entries.length ? entries.map(([t, v]) => el("span", { class: "wchip" },
      el("small", {}, WL_TYPES[t]), " ", el("b", {}, t === "country" ? `${v} · ${regionName(v)}` : v),
      el("button", { class: "linkbtn", type: "button", "aria-label": `Remove ${v}`, onclick: () => wlRemove(t, v) }, "×")))
      : [el("p", { class: "fix" }, "Nothing yet. Add the vendors you run, your company and suppliers, ransomware groups or countries you care about.")]));
    if (!DATA) return;
    const ms = wlMatches();
    const nNew = ms.filter(m => m.isNew).length;
    $("wlmeta").textContent = !entries.length ? "" : ms.length ? `${ms.length} match${ms.length === 1 ? "" : "es"} now${nNew ? ` · ${nNew} new since your last visit` : ""}` : "No matches right now.";
    $("wlres").replaceChildren(...ms.slice(0, 80).map(m => {
      const tag = m.isNew ? el("span", { class: "b hot" }, "New") : null, why = el("small", {}, `Matched ${m.why.join(", ")}`);
      if (m.kind === "vuln") return el("div", { class: "v" }, el("div", {}, tag, " ", el("button", { class: "linkbtn grp", type: "button", onclick: () => jumpTo(m.v.id) }, m.v.title),
        el("small", {}, `${m.v.id} · ${risk(m.v).category} ${Math.round(risk(m.v).score)}${m.v.kev ? " · exploited" : ""}`), why),
        el("div", { class: "r" }, el("span", { class: "b risk " + risk(m.v).category }, risk(m.v).category)));
      if (m.kind === "claim") return el("div", { class: "v" }, el("div", {}, tag, " ", el("span", { class: "b warn" }, "Ransomware claim"), " ", el("b", {}, m.c.victim),
        el("small", {}, [m.c.date, regionName(m.c.country), m.c.sector].filter(Boolean).join(" · ")), why),
        el("div", { class: "r" }, el("button", { class: "linkbtn grp", type: "button", onclick: () => showGroup(m.c.group) }, m.c.group)));
      return el("div", { class: "v" }, el("div", {}, tag, " ", safeUrl(m.b.link) ? ext(m.b.link, m.b.title) : m.b.title, el("small", {}, `${m.b.source || ""} · ${m.b.date || ""}`), why));
    }));
  }
  function wlAdd(t, raw) {
    const vals = String(raw).split(",").map(v => wlNorm(t, v)).filter(v => v && v.length <= 80);
    if (!vals.length) return;
    if (t === "country" && vals.some(v => !/^[A-Z]{2}$/.test(v))) { toast("Use 2-letter country codes, e.g. LK"); return; }
    if (t === "cve" && vals.some(v => !/^CVE-\d{4}-\d{4,7}$/.test(v))) { toast("Use the CVE-YYYY-NNNN format"); return; }
    if (t === "vendor") { $("watch").value = [...new Set([...watchList(), ...vals])].join(", "); store.set("tp-watch", $("watch").value); }
    else { WL[t] = [...new Set([...WL[t], ...vals])].slice(0, 100); wlSave(); }
    $("wlv").value = "";
    if (DATA) { renderVulns(); renderHero(); } renderWatch(); renderWatchCount();
  }
  function wlRemove(t, v) {
    if (t === "vendor") { $("watch").value = watchList().filter(x => x !== v).join(", "); store.set("tp-watch", $("watch").value); }
    else { WL[t] = WL[t].filter(x => x !== v); wlSave(); }
    if (DATA) { renderVulns(); renderHero(); } renderWatch(); renderWatchCount();
  }
  function wlExport() {
    const blob = new Blob([JSON.stringify({ threatpulse_watchlist: 1, ...WL, vendor: watchList() }, null, 2)], { type: "application/json" });
    const a = el("a", { href: URL.createObjectURL(blob), download: "threatpulse-watchlist.json" });
    document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function wlImport(file) {
    if (!file || file.size > 100000) { toast("That file is too large"); return; }
    file.text().then(txt => {
      let o; try { o = JSON.parse(txt); } catch { toast("Not a watchlist file"); return; }
      if (!o || o.threatpulse_watchlist !== 1) { toast("Not a ThreatPulse watchlist"); return; }
      for (const t of Object.keys(WL_TYPES)) if (Array.isArray(o[t])) wlAdd(t, o[t].filter(x => typeof x === "string").join(","));
      toast("Watchlist imported");
    });
  }

  // ------------------------------------------------------------------ sources
  const SOURCE_INFO = {
    "CISA KEV": ["Confirmed exploited vulnerabilities", "Authoritative"], "NIST NVD": ["CVE details and CVSS", "Authoritative"],
    "FIRST EPSS": ["Exploit probability", "Authoritative"], "CVE.org records (cvelistV5)": ["Vendor CVE records + CISA ADP/SSVC", "Authoritative"],
    "Nuclei templates": ["Public scanner templates", "Community"], "ransomware.live": ["Ransomware leak-site claims", "Community tracker"],
    "RansomLook": ["Ransomware leak-site claims", "Community tracker"], "Have I Been Pwned": ["Confirmed breaches", "Verified"],
    "Dark-web leak reports": ["Researcher write-ups", "Claims"], "Breach news": ["Security news", "Media"], "News RSS": ["Security headlines", "Media"],
    "abuse.ch ThreatFox": ["IOCs", "Community, curated"], "abuse.ch URLhaus": ["Malware URLs", "Community, curated"],
    "abuse.ch MalwareBazaar": ["Malware hashes", "Community, curated"], "abuse.ch Feodo Tracker": ["Botnet C2 IPs", "Community, curated"],
    "Outage checks": ["Vendor status pages", "Official"], "MITRE ATT&CK": ["Threat groups, techniques, software", "Authoritative"],
    "ransomware.live groups": ["Ransomware group profiles, TTPs", "Community tracker"],
    "Correlation engine": ["Evidence-backed links between the above", "Derived (ThreatPulse)"],
  };
  let HEALTH = null, hLoading = null;
  const HSTATE = { healthy: ["b ok", "Healthy"], degraded: ["b warn", "Degraded"], stale: ["b warn", "Stale"], failing: ["b hot", "Failing"],
    down: ["b hot", "Down"], unknown: ["b", "Unknown"], retired: ["b", "Not used now"] };
  function healthStrip(runs) {
    const W = 168, H = 14, last = (runs || []).slice(-W), bw = W / Math.max(last.length, 24);
    const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "hstrip", role: "img", "aria-label": "Recent runs: green ok, red failed" });
    last.forEach((r, i) => { const rc = svg("rect", { x: i * bw, y: 0, width: Math.max(1, bw - 0.6), height: H, rx: 1, class: r[1] ? "okc" : "failc" }); rc.append(svg("title", {}, `${r[0].slice(0, 16).replace("T", " ")} UTC · ${r[1] ? "ok" : "failed"}${r[2] >= 0 ? ` · ${r[2]} records` : ""}`)); g.append(rc); });
    return g;
  }
  function renderSources() {
    if (!HEALTH && !hLoading) hLoading = fetch("data/health.json", { cache: "no-cache" }).then(r => r.ok ? r.json() : null).catch(() => null)
      .then(j => { HEALTH = j || { sources: {}, freshness: {} }; renderSources(); });
    const rows = Object.entries(DATA.source_status || {});
    const hs = (HEALTH && HEALTH.sources) || {};
    const bad = Object.entries(hs).filter(([, v]) => ["down", "failing", "stale", "degraded"].includes(v.state));
    const fresh = Object.entries((HEALTH && HEALTH.freshness) || {});
    const fmtAge = h => h == null ? "—" : h < 1 ? "under 1 h" : h < 48 ? `${Math.round(h)} h` : `${Math.round(h / 24)} days`;
    $("sources").replaceChildren(
      el("div", { class: "overall " + (bad.length ? "warn" : "good") }, el("b", {}, bad.length ? `${bad.length} feed${bad.length === 1 ? " needs" : "s need"} attention` : "All feeds healthy"),
        el("span", {}, ` · ${rows.filter(([, v]) => v.ok).length} of ${rows.length} answered on the last refresh (${ago(DATA.generated)}). A failing feed keeps showing its last good data.`)),
      ...(fresh.length ? [el("h3", { class: "sub" }, "Data freshness · age of the newest item"),
        el("div", { class: "grid" }, fresh.map(([k, v]) => el("div", { class: "svc " + (v.state === "stale" ? "degraded" : "") },
          el("div", { class: "sh" }, el("b", {}, k), el("span", { class: v.state === "fresh" ? "b ok" : v.state === "stale" ? "b warn" : "b" }, v.state)),
          el("small", {}, `Newest ${fmtAge(v.age_hours)} old · expected within ${fmtAge(v.expected_within_hours)}`))))] : []),
      el("h3", { class: "sub" }, "Feed health · last 7 days"),
      el("div", { class: "tblwrap" }, el("table", { class: "tbl" },
        el("thead", {}, el("tr", {}, ["Feed", "Provides", "State", "Uptime 7 d", "Recent runs", "Last success", "Detail"].map(h => el("th", { scope: "col" }, h)))),
        el("tbody", {}, rows.map(([k, v]) => {
          const [what, kind] = SOURCE_INFO[k] || ["", ""], h = hs[k] || {}, st = HSTATE[h.state] || (v.ok ? HSTATE.healthy : HSTATE.failing);
          const det = h.reason || (v.ok ? [v.records != null && `${v.records} records`, h.usual_seconds ? `usually ${h.usual_seconds}s` : ""].filter(Boolean).join(" · ") : (v.error || "failed"));
          return el("tr", {}, el("td", {}, el("b", {}, k), el("br"), el("small", {}, kind)), el("td", {}, what),
            el("td", {}, el("span", { class: st[0] }, st[1])), el("td", {}, h.uptime_7d != null ? `${h.uptime_7d}%` : "—"),
            el("td", {}, h.runs ? healthStrip(h.runs) : "—"), el("td", {}, h.last_ok ? ago(h.last_ok) : "—"), el("td", {}, det));
        })))),
      el("p", { class: "fix" }, "Scores: CVSS, EPSS, SSVC and KEV are shown as published. The risk score is ThreatPulse's own. ",
        ext("https://github.com/zac4sick/threatpulse/blob/main/docs/METHODOLOGY.md", "Read the methodology")));
  }


  // ------------------------------------------------------------------ trends
  function columnChart(obj, label) {
    const keys = Object.keys(obj); if (!keys.length) return el("div", { class: "empty" }, "Not enough data yet.");
    const W = 720, H = 170, top = 22, max = Math.max(...Object.values(obj)), bw = (W - 8 * (keys.length - 1)) / keys.length;
    const g = svg("svg", { viewBox: `0 0 ${W} ${H + 18}`, class: "chart", role: "img", "aria-label": label });
    keys.forEach((k, i) => {
      const h = Math.max(2, (obj[k] / max) * (H - top)), x = i * (bw + 8), y = H - h;
      g.append(svg("rect", { class: "col", x, y, width: bw, height: h, rx: 3 }),
        svg("text", { x: x + bw / 2, y: y - 6, "text-anchor": "middle" }, obj[k]),
        svg("text", { x: x + bw / 2, y: H + 14, "text-anchor": "middle" }, k.split("-")[1] || k));
    });
    return g;
  }
  function barList(obj) {
    const e = Object.entries(obj || {}).sort((a, b) => b[1] - a[1]); if (!e.length) return el("div", { class: "empty" }, "Not enough data yet.");
    const max = Math.max(...e.map(x => x[1]));
    return el("div", {}, e.map(([k, v]) => el("div", { class: "hbar" }, el("span", { title: k }, k),
      svg("svg", { viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true" }, svg("rect", { x: 0, y: 0, height: 10, rx: 2, width: Math.max(2, (v / max) * 100) })),
      el("span", { class: "c" }, v))));
  }
  let HIST = null;
  function dailyChart(series, label, days = 90) {
    const end = today(), keys = [], vals = [];
    for (let i = days - 1; i >= 0; i--) { const d = new Date(end - i * DAY).toISOString().slice(0, 10); keys.push(d); vals.push(series[d] || 0); }
    if (!vals.some(Boolean)) return el("div", { class: "empty" }, "Not enough history yet.");
    const W = 720, H = 150, max = Math.max(...vals), bw = W / days;
    const g = svg("svg", { viewBox: `0 0 ${W} ${H + 18}`, class: "chart", role: "img", "aria-label": label });
    vals.forEach((v, i) => { if (v) { const h = Math.max(2, (v / max) * (H - 14)); const r = svg("rect", { class: "col", x: i * bw, y: H - h, width: Math.max(1, bw - 1.5), height: h, rx: 1 }); r.append(svg("title", {}, `${keys[i]}: ${v}`)); g.append(r); } });
    g.append(svg("text", { x: 0, y: H + 14 }, keys[0].slice(5)), svg("text", { x: W, y: H + 14, "text-anchor": "end" }, "today"),
      svg("text", { x: W, y: 10, "text-anchor": "end" }, `max ${max}`));
    return g;
  }
  function renderTrends() {
    const t = DATA.trends;
    if (!HIST) fetch("data/history.json", { cache: "no-cache" }).then(r => r.ok ? r.json() : { days: {} }).catch(() => ({ days: {} }))
      .then(h => { HIST = h || { days: {} }; renderTrends(); });
    const days = (HIST && HIST.days) || {};
    const pick = k => Object.fromEntries(Object.entries(days).filter(([, v]) => v[k] != null).map(([d, v]) => [d, v[k]]));
    const since = Object.keys(days).filter(d => days[d].risk).sort()[0];  // first day ThreatPulse itself recorded
    const rising = DATA.rising_groups || [];
    const claimDays14 = Object.entries(days).filter(([d, v]) => v.claims != null && Date.parse(d) >= today() - 14 * DAY).length;
    const spanDays = claimDays14 >= 10 ? 14 : 0;  // need most of the last two weeks before calling anything "rising"
    const riskDays = Object.entries(days).filter(([, v]) => v.risk);
    $("trends").replaceChildren(
      el("p", { class: "note" }, since ? `Daily tracking since ${since} (claim counts reach back further where trackers still list them). History grows with each refresh and is kept for a year.` : "Loading history…"),
      el("h3", { class: "sub" }, "Ransomware leak-site claims per day · 90 days"), el("div", { class: "card2" }, dailyChart(pick("claims"), "Ransomware claims per day")),
      el("h3", { class: "sub" }, "Rising ransomware groups · last 7 days vs the 7 before"),
      el("div", { class: "card2" }, spanDays >= 14 && rising.length ? el("div", {}, rising.map(r => el("div", { class: "hbar" }, el("span", {}, r.group),
        el("span", { class: "c" }, `${r.last_7d} (${r.change >= 0 ? "+" : ""}${r.change})`))))
        : el("div", { class: "empty" }, "Needs two weeks of claim history; it builds automatically.")),
      el("h3", { class: "sub" }, "New malicious indicators per day"), el("div", { class: "card2" }, dailyChart(pick("iocs"), "New indicators per day", 30)),
      el("h3", { class: "sub" }, "Critical and High vulnerabilities on the site"),
      el("div", { class: "card2" }, riskDays.length > 1 ? dailyChart(Object.fromEntries(riskDays.map(([d, v]) => [d, (v.risk.Critical || 0) + (v.risk.High || 0)])), "Critical plus High vulnerabilities", 90)
        : el("div", { class: "empty" }, "Tracking started today; the line appears from tomorrow.")),
      el("h3", { class: "sub" }, "Exploited vulnerabilities added per week"), el("div", { class: "card2" }, columnChart(t.kev_by_week, "CISA KEV additions per week")),
      el("h3", { class: "sub" }, "Most active ransomware groups"), el("div", { class: "card2" }, barList(t.top_groups)),
      el("h3", { class: "sub" }, "Most targeted sectors"), el("div", { class: "card2" }, barList(t.top_sectors)),
      el("h3", { class: "sub" }, "Most active malware families · 24 h"), el("div", { class: "card2" }, barList(t.top_malware)));
    // pair each heading with its chart so wide screens can lay them out two per row
    const box = $("trends"), kids = [...box.children], grid = el("div", { class: "tgrid" });
    const lead = [];
    for (let i = 0; i < kids.length; i++) {
      if (kids[i].matches("h3.sub") && kids[i + 1]) {
        grid.append(el("div", { class: "tcell" }, kids[i], kids[i + 1])); i++;
      } else lead.push(kids[i]);
    }
    box.replaceChildren(...lead, grid);
  }

  // ------------------------------------------------------------------ hero, banner, footer
  // ------------------------------------------------------------------ motion helpers
  const REDUCED = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const counted = new WeakMap();
  function countTo(node, to) {
    const n = Number(to);
    if (!Number.isFinite(n) || REDUCED || counted.get(node) === n) { node.textContent = to; counted.set(node, n); return; }
    const from = counted.has(node) ? counted.get(node) : 0, t0 = performance.now(), dur = 700;
    counted.set(node, n);
    const step = t => {
      const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
      node.textContent = Math.round(from + (n - from) * e);
      if (k < 1 && counted.get(node) === n) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
    // background tabs pause animation frames: make sure the real number always lands
    setTimeout(() => { if (counted.get(node) === n) node.textContent = n; }, dur + 150);
  }
  let revealIO = null;
  function setupReveal() {
    if (REDUCED || !("IntersectionObserver" in window) || !("MutationObserver" in window)) return;
    let ioAlive = false;
    // safety net: if the observer never reports (hidden page, unusual webview), show everything
    const unhideAll = () => { if (!ioAlive) $$(".rv").forEach(x => { x.classList.remove("rv", "in"); x.style.transitionDelay = ""; }); };
    setTimeout(unhideAll, 2500);
    document.addEventListener("visibilitychange", () => setTimeout(unhideAll, 600));
    revealIO = new IntersectionObserver(es => { ioAlive = true; es.forEach(e => {
      if (!e.isIntersecting) return;
      const t = e.target;
      t.classList.add("in"); revealIO.unobserve(t);
      const done = () => { t.classList.remove("rv", "in"); t.style.transitionDelay = ""; };
      t.addEventListener("transitionend", done, { once: true });
      setTimeout(done, 1200);  // in case transitionend never fires
    }); }, { rootMargin: "0px 0px -4% 0px", threshold: 0.02 });
    const SEL = ".card, .svc, .card2, .list > .v, .list > .day, .overall, .expo, .hibp";
    new MutationObserver(muts => {
      let i = 0;
      for (const m of muts) for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        const items = n.matches(SEL) ? [n] : [...n.querySelectorAll(SEL)];
        for (const it of items) {
          if (it.classList.contains("rv")) continue;
          it.classList.add("rv");
          it.style.transitionDelay = `${Math.min(i++, 12) * 35}ms`;  // CSSOM, allowed by the CSP
          revealIO.observe(it);
        }
      }
    }).observe($("content"), { childList: true, subtree: true });
  }

  function renderHero() {
    const st = DATA.stats;
    $("updated").textContent = "Updated " + ago(DATA.generated);
    $("updated").title = new Date(DATA.generated).toLocaleString();
    countTo($("heroN"), st.kev_7d);
    $("heroN").classList.toggle("calm", st.kev_7d === 0);
    $("heroL").textContent = st.kev_7d === 0 ? "no new actively exploited flaws this week" : `actively exploited flaw${st.kev_7d === 1 ? "" : "s"} added this week`;
    $("dot").classList.toggle("calm", st.kev_7d === 0);
    countTo($("sX"), st.exploited_30d);
    countTo($("sRw"), st.ransomware_linked);
    const sa = S.region === "sa";
    countTo($("sV"), sa ? st.victims_south_asia : st.victims);
    $("sVl").textContent = sa ? "Leak claims · South Asia" : "Leak-site claims";
    const outN = (st.services_issues || 0) + (st.sites_down || 0);
    if (DATA.outages) countTo($("sO"), outN); else $("sO").textContent = "–";
    $("tOut").className = "tile " + (outN ? "hot" : "good");

    // "Do this first": the P1 with the nearest CISA deadline, preferring your stack
    const p1 = DATA.vulns.filter(v => v.kev || risk(v).category === "Critical");
    const pick = p1.filter(isWatched).sort((a, b) => (a.due || "9").localeCompare(b.due || "9"))[0]
      || p1.filter(v => v.due && daysFrom(v.due) >= -3).sort((a, b) => a.due.localeCompare(b.due))[0] || p1[0];
    $("first").replaceChildren(pick ? el("div", { class: "first" },
      el("div", {}, el("div", { class: "k" }, isWatched(pick) ? "Do this first · on your stack" : "Do this first"),
        el("div", { class: "t" }, `Patch ${pick.title}`),
        el("small", {}, [pick.id, pick.due ? `CISA deadline ${pick.due} (${relDay(pick.due)})` : null, pick.ransomware ? "used by ransomware" : null].filter(Boolean).join(" · "))),
      el("button", { class: "btn primary", type: "button", onclick: () => jumpTo(pick.id) }, "See details")) : "");

    // counts on tabs
    const cv = $("cVulns"); cv.textContent = DATA.vulns.filter(v => risk(v).category === "Critical").length; cv.className = "count hot"; cv.title = "Critical risk";
    const cr = $("cRansom"); cr.textContent = victims().length; cr.className = "count";
    const recent = breachItems().filter(b => daysFrom(b.date) >= -7).length;
    const cb = $("cBreach"); cb.textContent = recent || ""; cb.className = "count"; cb.title = "Reports in the last 7 days"; cb.hidden = !recent;
    const co = $("cOut"); co.textContent = DATA.outages ? outN : ""; co.className = outN ? "count hot" : "count"; co.hidden = !DATA.outages;

    const list = victims().slice(0, 25);
    $("ticker").hidden = !list.length;
    if ($("tickhead")) $("tickhead").hidden = !list.length;
    if ($("tickLabel")) $("tickLabel").textContent = S.region === "sa" ? "Latest ransomware claims · South Asia" : "Latest ransomware leak-site claims";
    $("track").replaceChildren(...list.map(r => el("span", {}, el("em", {}, r.group),
      `${r.victim}${r.country ? " (" + r.country + ")" : ""}   ·   `)));
  }

  function renderBanner() {
    const age = (Date.now() - Date.parse(DATA.generated)) / 36e5;
    const failed = Object.entries(DATA.source_status || {}).filter(([, v]) => !v.ok).map(([k]) => k);
    const msgs = [];
    if (age > 3) msgs.push(el("div", { class: "banner warn", role: "status" }, `Data is ${Math.round(age)} hours old — the scheduled refresh may be paused. Numbers below may be out of date.`));
    if (failed.length) msgs.push(el("div", { class: "banner", role: "status" }, `Some feeds didn't respond on the last refresh (${failed.join(", ")}). Showing their last good data.`));
    $("banner").replaceChildren(...msgs);
    $("status").replaceChildren(...Object.entries(DATA.source_status || {}).map(([k, v]) =>
      el("span", { title: v.ok ? `OK (${v.seconds}s)` : "Failed on last refresh" }, el("i", { class: v.ok ? "" : "bad" }), k)));
  }

  function renderAll() { renderBanner(); renderHero(); renderVulns(); fillGroups(); renderRansom(); renderBreaches(); renderOutages(); renderIntel(); renderTrends(); renderSources(); if (S.tab === "actors" || GROUPS) renderActors(); if (S.tab === "graph" || GRAPH) renderGraph();
    if (S.tab === "briefing" || BRIEF) renderBriefing(); renderWatch(); renderWatchCount(); if ($("xq").value) renderExposure(); }

  // ------------------------------------------------------------------ navigation
  function show(tab, scroll) {
    if (!TABS.includes(tab)) tab = "vulns";
    S.tab = tab;
    TABS.forEach(t => { $("p-" + t).hidden = t !== tab; });
    $$("nav.tabs a").forEach(a => {
      if (a.dataset.tab === tab) { a.setAttribute("aria-current", "page"); a.scrollIntoView({ inline: "center", block: "nearest" }); }
      else a.removeAttribute("aria-current");
    });
    if (tab === "actors" && DATA) renderActors();
    if (tab === "graph" && DATA) renderGraph();
    if (tab === "briefing" && DATA) renderBriefing();
    if (tab === "watch" && DATA) { renderWatch(); lastSeen = new Date().toISOString(); store.set(LAST_KEY, lastSeen); setTimeout(renderWatchCount, 4000); }
    if (scroll) $("p-" + tab).scrollIntoView({ block: "start" });
  }
  function jumpTo(id) {
    S.chip = "all"; S.q = ""; $("q").value = ""; S.vLimit = Math.max(S.vLimit, DATA.vulns.length);
    renderVulns(); location.hash = "#vulns"; show("vulns");
    const c = document.getElementById("v-" + id);
    if (c) { c.scrollIntoView({ block: "center" }); c.classList.remove("flash"); void c.offsetWidth; c.classList.add("flash"); const d = c.querySelector("details"); if (d) d.open = true; }
  }

  function wire() {
    setupReveal();
    const topBar = document.querySelector(".top");
    let ticking = false;
    window.addEventListener("scroll", () => {
      if (ticking) return; ticking = true;
      requestAnimationFrame(() => { topBar.classList.toggle("scrolled", window.scrollY > 8); ticking = false; });
    }, { passive: true });
    window.addEventListener("hashchange", () => show(location.hash.slice(1), true));
    $$(".tile").forEach(t => t.addEventListener("click", () => {
      if (t.dataset.chip) { S.chip = t.dataset.chip; S.vLimit = 20; if (DATA) renderVulns(); }
      if (location.hash === "#" + t.dataset.go) show(t.dataset.go, true); else location.hash = "#" + t.dataset.go;
    }));
    $$(".chip[data-chip]").forEach(c => c.addEventListener("click", () => {
      S.chip = c.dataset.chip; S.vLimit = 20;
      if (S.chip === "watch" && !watchList().length) $("stackBox").open = true;
      if (DATA) renderVulns();
    }));
    $("q").addEventListener("input", e => { S.q = e.target.value.trim(); S.vLimit = 20; if (DATA) renderVulns(); });
    $("sort").addEventListener("change", e => { S.sort = e.target.value; if (DATA) renderVulns(); });
    $("clear").addEventListener("click", () => { S.chip = "all"; S.q = ""; $("q").value = ""; renderVulns(); });
    $("moreV").addEventListener("click", () => { S.vLimit += 20; renderVulns(); });
    $("watch").value = store.get("tp-watch") || "";
    if ($("watch").value) $("stackBox").open = false;
    $("watch").addEventListener("input", () => { store.set("tp-watch", $("watch").value); if (DATA) { renderVulns(); renderHero(); } });
    $("rq").addEventListener("input", e => { S.rq = e.target.value.trim(); S.rLimit = 60; if (DATA) renderRansom(); });
    $("rg").addEventListener("change", e => { S.rg = e.target.value; S.rLimit = 60; if (DATA) renderRansom(); });
    $("moreR").addEventListener("click", () => { S.rLimit += 60; renderRansom(); });
    $("bq").addEventListener("input", e => { S.bq = e.target.value.trim(); S.bLimit = 40; if (DATA) renderBreaches(); });
    $$(".bchip").forEach(c => c.addEventListener("click", () => { S.bkind = c.dataset.kind; S.bLimit = 40; if (DATA) renderBreaches(); }));
    $("moreB").addEventListener("click", () => { S.bLimit += 40; renderBreaches(); });
    let aT;
    $("aq").addEventListener("input", e => { clearTimeout(aT); aT = setTimeout(() => { A.q = e.target.value.trim(); A.limit = 20; if (DATA) renderActors(); }, 150); });
    $$(".aseg button").forEach(b => b.addEventListener("click", () => { A.view = b.dataset.view; A.limit = 20; if (DATA) renderActors(); }));
    $("asa").addEventListener("click", () => { A.sa = !A.sa; if (DATA) renderActors(); });
    $("moreA").addEventListener("click", () => { A.limit += 20; renderActors(); });
    $$(".bseg button").forEach(b => b.addEventListener("click", () => { B.kind = b.dataset.kind; B.idx = 0; renderBriefing(); }));
    $("bdate").addEventListener("change", e => { B.idx = Number(e.target.value) || 0; renderBriefing(); });
    $("wlform").addEventListener("submit", e => { e.preventDefault(); wlAdd($("wlt").value, $("wlv").value); });
    $("wlexp").addEventListener("click", wlExport);
    $("wlimp").addEventListener("change", e => { wlImport(e.target.files[0]); e.target.value = ""; });
    let gT;
    $("gq").addEventListener("input", () => { clearTimeout(gT); gT = setTimeout(() => DATA && renderGraph(), 150); });
    let xT;
    $("xq").addEventListener("input", () => { clearTimeout(xT); xT = setTimeout(() => DATA && renderExposure(), 200); });
    let iT;
    $("iq").addEventListener("input", () => { clearTimeout(iT); iT = setTimeout(() => DATA && renderIntel(), 150); });
    $("it").addEventListener("change", () => DATA && renderIntel());

    $$(".seg:not(.aseg):not(.bseg) button").forEach(b => b.addEventListener("click", () => {
      S.region = b.dataset.region; store.set("tp-region", S.region);
      $$(".seg:not(.aseg):not(.bseg) button").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
      if (DATA) { renderHero(); fillGroups(); renderRansom(); renderBreaches(); renderIntel(); if (GROUPS) renderActors(); }
    }));
    $$(".seg:not(.aseg):not(.bseg) button").forEach(x => x.setAttribute("aria-pressed", String(x.dataset.region === S.region)));

    $("theme").addEventListener("click", () => {
      const root = document.documentElement;
      const dark = root.dataset.theme ? root.dataset.theme === "dark" : !matchMedia("(prefers-color-scheme: light)").matches;
      root.dataset.theme = dark ? "light" : "dark"; store.set("tp-theme", root.dataset.theme);
      toast(dark ? "Light mode" : "Dark mode");
    });
    $("refresh").addEventListener("click", () => load(true));
    const dlg = $("glossary");
    $("help").addEventListener("click", () => (dlg.showModal ? dlg.showModal() : dlg.setAttribute("open", "")));
    $("gClose").addEventListener("click", () => dlg.close());
    dlg.addEventListener("click", e => { if (e.target === dlg) dlg.close(); });

    document.addEventListener("keydown", e => {
      if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
        e.preventDefault(); location.hash = "#vulns"; show("vulns"); $("q").focus();
      }
    });
    const top = $("totop");
    window.addEventListener("scroll", () => top.classList.toggle("show", scrollY > 800), { passive: true });
    top.addEventListener("click", () => scrollTo({ top: 0 }));
    show(location.hash.slice(1) || "vulns");
  }

  // ------------------------------------------------------------------ data
  async function load(manual) {
    const btn = $("refresh"), before = DATA && DATA.generated;
    if (manual) { btn.disabled = true; btn.classList.add("spin"); }
    try {
      const inline = document.getElementById("tp-data");  // static preview build only
      let r = inline ? null : await fetch("data.json", { cache: "no-cache" });
      if (r && !r.ok) r = await fetch("api/data", { cache: "no-cache" });  // Cloud Run variant
      if (r && r.status === 503) { $("updated").textContent = "First refresh running…"; setTimeout(load, 30000); return; }
      if (r && !r.ok) throw new Error(String(r.status));
      DATA = inline ? JSON.parse(inline.textContent) : await r.json();
      DATA.vulns = DATA.vulns || []; DATA.ransomware = DATA.ransomware || []; DATA.breaches = DATA.breaches || [];
      DATA.iocs = DATA.iocs || []; DATA.news = DATA.news || []; DATA.trends = DATA.trends || {};
      renderAll();
      if (manual) toast(before && before === DATA.generated ? `Already up to date · data from ${ago(DATA.generated)}` : `Updated · data from ${ago(DATA.generated)}`);
    } catch (e) {
      $("updated").textContent = "Data unavailable";
      if (manual) toast("Couldn't reach the server — try again shortly");
      else $("list").replaceChildren(el("div", { class: "empty" }, "Couldn't load the latest data. Try refreshing in a minute."));
    } finally {
      if (manual) setTimeout(() => { btn.disabled = false; btn.classList.remove("spin"); }, 400);
    }
  }

  wire(); load();
  setInterval(() => { if (!document.hidden && !document.getElementById("tp-data")) load(); }, 10 * 60 * 1000);
  setInterval(() => { if (DATA) $("updated").textContent = "Updated " + ago(DATA.generated); }, 60 * 1000);
})();
