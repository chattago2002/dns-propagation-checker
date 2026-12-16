# DNS Propagation Checker

App locale (Python + Flask) per controllare la propagazione DNS di uno o più domini, in stile whatsmydns.net.

Per ogni dominio e tipo di record:

1. trova i nameserver autoritativi e li interroga direttamente (la "verità" della zona);
2. interroga 67 resolver pubblici in 40+ paesi, in parallelo;
3. confronta ogni risposta con quella autoritativa e mostra quanti resolver sono allineati.

Se i nameserver autoritativi non sono raggiungibili, l'app usa la risposta più diffusa tra i resolver.

Tutti i comandi vanno eseguiti dalla cartella del progetto.

## Installazione (setup iniziale)

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Avvio

```bash
.venv/bin/python app.py
```

Poi apri http://127.0.0.1:5055 (porta cambiabile con `--port`). Ctrl/Cmd+Invio nella casella dei domini avvia la ricerca. Per fermare l'app premi Ctrl+C nel terminale.

## Uso

- Inserisci i domini, uno per riga (accetta anche URL e domini IDN; massimo 10).
- Scegli i tipi di record: A, AAAA, CNAME, MX, NS, TXT, SOA, CAA.
- Una ricerca richiede di solito 2-4 secondi. I resolver che non rispondono entro 3 s (con un secondo tentativo) risultano "senza risposta".
- "Mostra solo differenze ed errori" nasconde i resolver allineati.
- Ogni dominio è una scheda che si apre e si chiude cliccando sull'intestazione, dove resta visibile l'esito per tipo di record. "Apri tutti" e "Chiudi tutti" agiscono su tutte le schede.

## Cosa significa il risultato

- ✓ allineato: la risposta coincide con quella attesa.
- ≠ diverso: il resolver risponde, ma con dati diversi. Può essere cache non scaduta (propagazione in corso) oppure una risposta legittimamente variabile (CDN, DNS geografico, round-robin).
- ✕ senza risposta: timeout, SERVFAIL, REFUSED, risposta troncata senza TCP, ecc.
- La percentuale di propagazione è calcolata solo sui resolver che hanno risposto: allineati / (allineati + diversi). I "senza risposta" sono esclusi (es. 66 allineati, 0 diversi, 1 senza risposta = 100%).
- Se il nome è un CNAME verso un nome della stessa zona (es. `www` → apex), si confrontano gli indirizzi finali: sono quelli che stai cambiando. I resolver che restituiscono direttamente l'IP senza il CNAME risultano allineati se l'IP coincide.
- Se il CNAME punta fuori dalla zona (es. un CDN), si confronta solo il CNAME, non gli IP finali.
- Se i nameserver autoritativi rispondono in modo diverso tra loro (zona non sincronizzata) non viene scelta una risposta attesa: i server e i resolver sono raggruppati per valore (A, B, ...) e non viene calcolata una percentuale.

## Limiti

- I resolver "anycast" (Google, Cloudflare, Quad9, OpenDNS, ...) rispondono dal nodo più vicino a te, non da un luogo fisso.
- Le località degli altri resolver derivano dalla geolocalizzazione dell'IP e sono indicative.
- Molti resolver di provider locali sono aperti ma non garantiti nel tempo.

## Gestire l'elenco dei resolver

L'elenco è in `resolvers.json` (campi: `name`, `ip`, `country`, `city`, `region`, `anycast`). Per vedere quali rispondono ancora:

```bash
.venv/bin/python app.py --check
```

Rimuovi o sostituisci quelli che risultano `KO`. Un elenco più ampio di resolver è disponibile su https://public-dns.info/.

## Struttura

```
app.py            backend Flask + logica DNS (dnspython)
resolvers.json    resolver interrogati
templates/        pagina HTML
static/           app.js, style.css
```

L'app ascolta solo su 127.0.0.1 e non salva nulla su disco.
