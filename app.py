#!/usr/bin/env python3
"""DNS Propagation Checker.

App locale che interroga resolver DNS pubblici sparsi nel mondo e confronta
le risposte con quelle dei nameserver autoritativi del dominio.

Uso:
    python app.py                 # avvia la web UI su http://127.0.0.1:5055
    python app.py --check         # verifica quali resolver in resolvers.json rispondono
    python app.py --port 8080
"""
from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
from flask import Flask, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent
RESOLVERS_FILE = BASE_DIR / "resolvers.json"

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
MAX_DOMAINS = 10
TIMEOUT = 3.0          # secondi per tentativo
ATTEMPTS = 2           # tentativi per ogni server (solo in caso di timeout)
MAX_WORKERS = 100
BOOTSTRAP_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]  # per trovare gli NS autoritativi

LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")

app = Flask(__name__)


# --------------------------------------------------------------------------
# Input
# --------------------------------------------------------------------------
def load_resolvers() -> list[dict]:
    with open(RESOLVERS_FILE, encoding="utf-8") as f:
        return json.load(f)


def normalize_domain(raw: str) -> str | None:
    """Ripulisce l'input dell'utente e restituisce un nome DNS valido (o None)."""
    s = raw.strip().lower()
    if not s:
        return None
    if "://" in s:
        s = urlparse(s).hostname or ""
    s = s.split("/")[0].split("?")[0].split("#")[0].rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(s) > 253 or "." not in s:
        return None
    if not all(LABEL_RE.match(label) for label in s.split(".")):
        return None
    return s


def parse_domains(text: str) -> list[str]:
    seen, out = set(), []
    for token in re.split(r"[\s,;]+", text):
        d = normalize_domain(token)
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


# --------------------------------------------------------------------------
# Query DNS
# --------------------------------------------------------------------------
def query_server(ip: str, domain: str, rtype: str, recursive: bool = True,
                 zone: dns.name.Name | None = None) -> dict:
    """Invia una query DNS direttamente a `ip` e normalizza la risposta.

    `zone` è la zona autoritativa del dominio: serve a capire se una catena di
    CNAME resta dentro la zona dell'utente (gli IP finali vanno confrontati)
    o punta fuori (es. un CDN: si confronta solo il CNAME).
    """
    qname = dns.name.from_text(domain)
    rdtype = dns.rdatatype.from_text(rtype)
    msg = dns.message.make_query(qname, rdtype, use_edns=0, payload=4096)
    if not recursive:
        msg.flags &= ~dns.flags.RD

    t0 = time.perf_counter()
    resp = None
    error = "timeout"
    for _ in range(ATTEMPTS):
        try:
            resp = dns.query.udp(msg, ip, timeout=TIMEOUT, ignore_trailing=True)
            if resp.flags & dns.flags.TC:
                # Risposta troncata: serve TCP, che alcuni resolver non accettano.
                try:
                    resp = dns.query.tcp(msg, ip, timeout=TIMEOUT)
                except (OSError, dns.exception.DNSException):
                    error = "risposta troncata (TCP non raggiungibile)"
                    resp = None
            break
        except dns.exception.Timeout:
            error = "timeout"
        except (OSError, dns.exception.DNSException) as e:
            error = f"errore di rete: {e.__class__.__name__}"
            break
    ms = round((time.perf_counter() - t0) * 1000)

    if resp is None:
        return {"status": "timeout" if error == "timeout" else "error",
                "detail": None if error == "timeout" else error,
                "records": [], "key": None, "ttl": None, "ms": ms}

    rcode = resp.rcode()
    if rcode == dns.rcode.NXDOMAIN:
        return {"status": "nxdomain", "records": [], "key": ["<NXDOMAIN>"], "ttl": None, "ms": ms}
    if rcode != dns.rcode.NOERROR:
        return {"status": "error", "detail": dns.rcode.to_text(rcode),
                "records": [], "key": None, "ttl": None, "ms": ms}

    records: list[str] = []      # tutto quello che vede l'utente (catena CNAME inclusa)
    cname_map: dict = {}         # owner -> target, per seguire la catena
    for rrset in resp.answer:
        if rrset.rdtype == dns.rdatatype.CNAME:
            for rd in rrset:
                text = f"CNAME → {rd.to_text()}" if rdtype != dns.rdatatype.CNAME else rd.to_text()
                records.append(text)
                cname_map.setdefault(rrset.name, []).append((rd.target, rrset.ttl))
        elif rrset.rdtype == rdtype:
            for rd in rrset:
                records.append(rd.to_text())

    def rdata_at(owner) -> tuple[list[str], list[int]]:
        out, ttls = [], []
        for rrset in resp.answer:
            if rrset.rdtype == rdtype and rrset.name == owner:
                out += [rd.to_text().lower() for rd in rrset]
                ttls.append(rrset.ttl)
        return out, ttls

    if rdtype == dns.rdatatype.CNAME:
        # Query esplicita di CNAME: si confronta il CNAME stesso.
        key, ttls = rdata_at(qname)
        key.sort()
    elif qname in cname_map:
        # Il nome è un CNAME: seguo la catena fino al nome finale.
        chain = []
        cur, ttls = qname, []
        while cur in cname_map and len(chain) < 10:
            target, ttl = cname_map[cur][0]
            chain.append(target)
            ttls.append(ttl)
            cur = target
        in_zone = zone is not None and all(t.is_subdomain(zone) for t in chain)
        if in_zone:
            # Il target è nella zona dell'utente: il suo valore finale fa parte di ciò
            # che si sta propagando. Si confrontano gli indirizzi finali, così anche
            # i resolver che "appiattiscono" il CNAME risultano allineati.
            final, final_ttls = rdata_at(cur)
            ttls += final_ttls
            key = sorted(final) if final else ["CNAME", *sorted(t.to_text().lower() for t in chain)]
        else:
            # Target esterno (es. CDN): gli IP finali possono variare legittimamente.
            key = ["CNAME", chain[0].to_text().lower()]
    else:
        key, ttls = rdata_at(qname)
        key.sort()

    if not records:
        return {"status": "nodata", "records": [], "key": ["<NODATA>"], "ttl": None, "ms": ms}
    return {"status": "ok", "records": sorted(records), "key": key,
            "ttl": min(ttls) if ttls else None, "ms": ms}


def make_bootstrap_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = BOOTSTRAP_RESOLVERS
    r.timeout, r.lifetime = 2.0, 6.0
    return r


def find_authoritative(domain: str) -> dict:
    """Trova la zona e i nameserver autoritativi (con IP) di un dominio."""
    res = make_bootstrap_resolver()
    out = {"zone": None, "servers": []}
    try:
        zone = dns.resolver.zone_for_name(domain, resolver=res)
        out["zone"] = zone.to_text()
        ns_names = sorted(rd.target.to_text() for rd in res.resolve(zone, "NS"))
    except dns.exception.DNSException:
        return out
    for ns in ns_names:
        try:
            ips = sorted(rd.address for rd in res.resolve(ns, "A"))
        except dns.exception.DNSException:
            continue
        if ips:
            out["servers"].append({"name": ns, "ip": ips[0]})
    return out


def lookup(domains: list[str], types: list[str], resolvers: list[dict]) -> list[dict]:
    with ThreadPoolExecutor(max_workers=min(len(domains), 10)) as ex:
        auth_info = dict(zip(domains, ex.map(find_authoritative, domains)))

    jobs = []  # (domain, rtype, kind, index, ip)
    for d in domains:
        for t in types:
            for i, s in enumerate(auth_info[d]["servers"]):
                jobs.append((d, t, "auth", i, s["ip"]))
            for i, r in enumerate(resolvers):
                jobs.append((d, t, "resolver", i, r["ip"]))

    zones = {d: dns.name.from_text(auth_info[d]["zone"]) if auth_info[d]["zone"] else None
             for d in domains}

    def run(job):
        d, t, kind, _i, ip = job
        return query_server(ip, d, t, recursive=(kind == "resolver"), zone=zones[d])

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        answers = list(ex.map(run, jobs))
    by_job = {(j[0], j[1], j[2], j[3]): a for j, a in zip(jobs, answers)}

    results = []
    for d in domains:
        info = auth_info[d]
        entry = {"domain": d, "zone": info["zone"], "authoritative": info["servers"], "types": {}}
        for t in types:
            auth = []
            for i, s in enumerate(info["servers"]):
                auth.append({**s, **by_job[(d, t, "auth", i)]})
            res = []
            for i, r in enumerate(resolvers):
                res.append({**r, **by_job[(d, t, "resolver", i)]})
            entry["types"][t] = summarize(auth, res)
        results.append(entry)
    return results


def summarize(auth: list[dict], res: list[dict]) -> dict:
    """Marca ogni resolver come allineato o no rispetto alla risposta attesa.

    Se i nameserver autoritativi concordano, quella è la risposta attesa.
    Se discordano non esiste una risposta "giusta" da scegliere: si raggruppano
    i server per valore (A, B, ...) e si mostra quanti resolver sono su ciascuno.
    """
    def k(item):
        return tuple(item["key"]) if item["key"] is not None else None

    auth_keys = Counter(k(a) for a in auth if k(a) is not None)
    expected, source, auth_consistent, variants = None, None, True, None
    if len(auth_keys) > 1:
        auth_consistent = False
        source = "authoritative"
        res_keys = Counter(k(r) for r in res if k(r) is not None)
        ordered = sorted(auth_keys, key=lambda v: (-auth_keys[v], -res_keys[v], v))
        letters = {v: chr(ord("A") + i) for i, v in enumerate(ordered)}
        for item in auth + res:
            kk = k(item)
            item["match"] = None if kk is None else "variant"
            item["variant"] = letters.get(kk)
        # resolver con un valore che nessun autoritativo restituisce
        extra = sorted(v for v in res_keys if v not in letters)
        for v in extra:
            letters[v] = chr(ord("A") + len(letters))
        for item in res:
            if k(item) is not None:
                item["variant"] = letters[k(item)]
        variants = [{"label": letters[v], "value": list(v),
                     "authoritative": auth_keys.get(v, 0), "resolvers": res_keys.get(v, 0)}
                    for v in letters]
        summary = {"total": len(res), "propagated": None, "different": None,
                   "failed": sum(1 for r in res if r["key"] is None)}
    else:
        if auth_keys:
            expected, source = next(iter(auth_keys)), "authoritative"
        else:
            res_keys = Counter(k(r) for r in res if k(r) is not None)
            if res_keys:
                expected, source = res_keys.most_common(1)[0][0], "majority"
        for item in auth + res:
            item["match"] = None if item["key"] is None else (k(item) == expected)
        summary = {"total": len(res),
                   "propagated": sum(1 for r in res if r["match"] is True),
                   "different": sum(1 for r in res if r["match"] is False),
                   "failed": sum(1 for r in res if r["match"] is None)}
    # `key` è un dettaglio interno: non serve al client
    for item in auth + res:
        item.pop("key", None)
    return {
        "expected": list(expected) if expected is not None else None,
        "source": source,
        "auth_consistent": auth_consistent,
        "variants": variants,
        "authoritative": auth,
        "resolvers": res,
        "summary": summary,
    }


# --------------------------------------------------------------------------
# Web
# --------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html", record_types=RECORD_TYPES, max_domains=MAX_DOMAINS)


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.get("/api/resolvers")
def api_resolvers():
    return jsonify(load_resolvers())


@app.post("/api/lookup")
def api_lookup():
    data = request.get_json(silent=True) or {}
    domains = parse_domains(str(data.get("domains", "")))
    types = [t for t in data.get("types", []) if t in RECORD_TYPES] or ["A"]
    if not domains:
        return jsonify(error="Nessun dominio valido. Inserisci ad esempio: esempio.it"), 400
    if len(domains) > MAX_DOMAINS:
        return jsonify(error=f"Massimo {MAX_DOMAINS} domini per volta."), 400
    t0 = time.perf_counter()
    results = lookup(domains, types, load_resolvers())
    return jsonify(results=results, elapsed_ms=round((time.perf_counter() - t0) * 1000))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def check_resolvers() -> None:
    """Controlla quali resolver in resolvers.json rispondono ancora."""
    resolvers = load_resolvers()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        out = list(ex.map(lambda r: query_server(r["ip"], "example.com", "A"), resolvers))
    dead = 0
    for r, o in zip(resolvers, out):
        good = o["status"] == "ok"
        dead += not good
        print(f"{'OK ' if good else 'KO '} {r['ip']:<16} {r['name']:<28} {o['status']:<9} {o['ms']} ms")
    print(f"\n{len(resolvers) - dead}/{len(resolvers)} resolver funzionanti")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="DNS Propagation Checker")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5055)
    ap.add_argument("--check", action="store_true", help="verifica i resolver e termina")
    args = ap.parse_args()
    if args.check:
        check_resolvers()
    else:
        print(f"Apri http://{args.host}:{args.port}")
        app.run(host=args.host, port=args.port, threaded=True)
