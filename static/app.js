"use strict";

const REGION_ORDER = ["Globale (anycast)", "Europa", "Nord America", "Sud America",
                      "Asia", "Oceania", "Africa", "Medio Oriente"];

// Crea elementi DOM usando solo textContent: i dati DNS (es. TXT) non sono affidabili.
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    else if (v !== null && v !== undefined && v !== false) el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function flag(cc) {
  if (!cc) return "🌐";
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 0x1F1E6 + c.charCodeAt(0) - 65));
}

function statusText(item) {
  switch (item.status) {
    case "nxdomain": return "NXDOMAIN (dominio inesistente)";
    case "nodata":   return "Nessun record";
    case "timeout":  return "Timeout";
    case "error":    return item.detail || "Errore";
    default:         return null;
  }
}

function recordsCell(item) {
  const txt = statusText(item);
  if (txt) return h("span", { class: "muted" }, txt);
  return h("div", {}, item.records.map(r => h("div", { class: "rec" }, r)));
}

function icon(match) {
  if (match === true)  return h("span", { class: "ic ok", title: "Allineato" }, "✓");
  if (match === false) return h("span", { class: "ic diff", title: "Risposta diversa" }, "≠");
  return h("span", { class: "ic fail", title: "Nessuna risposta valida" }, "✕");
}

function rowClass(match) {
  return match === true ? "ok" : match === false ? "diff" : "fail";
}

function whereCell(r) {
  const place = r.anycast ? "Anycast" : [r.city, r.country].filter(Boolean).join(", ");
  return h("td", {}, h("span", { class: "flag" }, flag(r.country)), " ", place || r.region);
}

function row(item, withWhere) {
  return h("tr", { class: rowClass(item.match) },
    h("td", { class: "c-ic" }, icon(item.match)),
    withWhere ? whereCell(item) : h("td", {}, item.name),
    h("td", {}, withWhere ? item.name : "", h("div", { class: "muted ip" }, item.ip)),
    h("td", {}, recordsCell(item)),
    h("td", { class: "num" }, item.ttl ?? "–"),
    h("td", { class: "num" }, item.ms + " ms"),
  );
}

function tableHead(firstCols) {
  return h("thead", {}, h("tr", {},
    h("th", {}), ...firstCols.map(c => h("th", {}, c)),
    h("th", {}, "Risposta"), h("th", { class: "num" }, "TTL"), h("th", { class: "num" }, "Tempo")));
}

function renderCard(domain, type, data) {
  const s = data.summary;
  const pct = s.total ? Math.round(100 * s.propagated / s.total) : 0;
  const seg = (n, cls) => h("span", { class: "seg " + cls, style: `width:${100 * n / s.total}%` });

  const expected = data.expected === null
    ? h("p", { class: "expected muted" }, "Nessuna risposta valida da nessun server.")
    : h("p", { class: "expected" },
        h("strong", {}, data.source === "authoritative" ? "Risposta attesa (nameserver autoritativi): " : "Risposta più diffusa (autoritativi non raggiungibili): "),
        data.expected.join("  ·  "));

  const warn = data.auth_consistent ? null
    : h("p", { class: "warn" }, "⚠ I nameserver autoritativi rispondono in modo diverso tra loro: la zona potrebbe non essere ancora sincronizzata.");

  const authBlock = data.authoritative.length
    ? h("details", {}, h("summary", {}, `Nameserver autoritativi (${data.authoritative.length})`),
        h("table", {}, tableHead(["Nameserver"]), h("tbody", {}, data.authoritative.map(a =>
          h("tr", { class: rowClass(a.match) },
            h("td", { class: "c-ic" }, icon(a.match)),
            h("td", {}, a.name),
            h("td", {}, h("span", { class: "muted ip" }, a.ip)),
            h("td", {}, recordsCell(a)),
            h("td", { class: "num" }, a.ttl ?? "–"),
            h("td", { class: "num" }, a.ms + " ms"))))))
    : null;

  // Resolver raggruppati per area geografica
  const groups = {};
  for (const r of data.resolvers) (groups[r.region] ||= []).push(r);
  const regions = [...REGION_ORDER.filter(r => groups[r]), ...Object.keys(groups).filter(r => !REGION_ORDER.includes(r))];
  const body = h("tbody", {});
  for (const region of regions) {
    const items = groups[region];
    const good = items.filter(i => i.match === true).length;
    body.append(h("tr", { class: "group" + (good === items.length ? " all-ok" : "") },
      h("td", { colspan: 6 }, `${region} — ${good}/${items.length} allineati`)));
    items.forEach(i => body.append(row(i, true)));
  }

  return h("section", { class: "card" },
    h("div", { class: "card-head" },
      h("span", { class: "badge" }, type),
      h("strong", {}, domain),
      h("span", { class: "pct" }, `${pct}% propagato`),
      h("span", { class: "counts muted" },
        `${s.propagated} allineati · ${s.different} diversi · ${s.failed} senza risposta`)),
    h("div", { class: "bar" }, seg(s.propagated, "ok"), seg(s.different, "diff"), seg(s.failed, "fail")),
    expected, warn, authBlock,
    h("table", { class: "resolvers" }, tableHead(["Località", "Provider"]), body));
}

function renderDomain(entry) {
  const ns = entry.authoritative.map(a => a.name.replace(/\.$/, "")).join(", ");
  const head = h("div", { class: "domain-head" },
    h("h2", {}, entry.domain),
    h("p", { class: "muted" }, entry.zone
      ? `Zona: ${entry.zone.replace(/\.$/, "")} · NS: ${ns || "non trovati"}`
      : "Zona autoritativa non trovata: il dominio potrebbe non esistere."));
  return h("div", { class: "domain" }, head,
    Object.entries(entry.types).map(([t, d]) => renderCard(entry.domain, t, d)));
}

const form = document.getElementById("form");
const go = document.getElementById("go");
const statusEl = document.getElementById("status");
const resultsEl = document.getElementById("results");
const toolbar = document.getElementById("toolbar");
const onlyIssues = document.getElementById("only-issues");

onlyIssues.addEventListener("change", () => resultsEl.classList.toggle("only-issues", onlyIssues.checked));

// Ctrl/Cmd+Invio per avviare
document.getElementById("domains").addEventListener("keydown", e => {
  if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) form.requestSubmit();
});

form.addEventListener("submit", async e => {
  e.preventDefault();
  const domains = document.getElementById("domains").value;
  const types = [...form.querySelectorAll("input[name=type]:checked")].map(i => i.value);
  go.disabled = true;
  statusEl.className = "";
  statusEl.textContent = "Interrogo i resolver…";
  const t0 = performance.now();
  try {
    const resp = await fetch("/api/lookup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domains, types }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Errore sconosciuto");
    resultsEl.replaceChildren(...data.results.map(renderDomain));
    toolbar.hidden = false;
    statusEl.textContent = `Completato in ${((performance.now() - t0) / 1000).toFixed(1)} s`;
  } catch (err) {
    statusEl.className = "error";
    statusEl.textContent = err.message;
  } finally {
    go.disabled = false;
  }
});
