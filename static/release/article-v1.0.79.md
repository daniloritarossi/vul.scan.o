# Articolo LinkedIn — VUL.SCAN.O v1.0.79

Due versioni dello stesso articolo, inglese e italiano: pubblicarle come due
articoli separati (LinkedIn non gestisce le traduzioni di un articolo).

- **Copertina**: `banner-v1.0.79.png`. LinkedIn consiglia 1920×1080; il banner
  è 1200×630 @2x e regge, ma controlla il ritaglio nell'anteprima.
- **Come incollare**: apri `article-v1.0.79.html` nel browser, seleziona una
  versione, copia e incolla nell'editor articoli. Titoli, grassetti ed elenchi
  restano. Il titolo va nel campo titolo, non nel corpo.
- **Post di lancio**: quando pubblichi, LinkedIn chiede un testo di
  accompagnamento. Usa la «variante corta» di `linkedin-v1.0.79.md`.

Linea editoriale, come per il post: si racconta il difetto chiuso, **non** gli
altri punti emersi dal test di sicurezza, che sono ancora aperti. Nessun numero
o dettaglio va aggiunto senza averlo verificato: ogni affermazione qui sotto è
stata misurata sull'installazione reale.

---

## English

### Title

"Demo keys, local use only": the comment that handed out every installation's database

### Subtitle

What I found when I attacked my own project before calling it stable — and four lessons for anyone who ships software people install themselves.

### Body

For months VUL.SCAN.O carried a "-beta" suffix. It is a self-hosted, open-source vulnerability management platform: it aggregates findings, tracks them through their lifecycle and keeps a tamper-evident audit trail. The label was a comfortable place to stand. Beta means "don't hold me to it".

Before removing it, I did what the product asks its own users to do: I looked at it the way an attacker would.

## Six roles, one uncomfortable result

The application has six roles, from an admin who configures everything to a stakeholder who sees read-only data about their own servers and nothing else. The test covered all of them, plus the anonymous visitor. Does each role reach only what it should? Does a department head see only their own hosts, on every one of sixteen read endpoints? Can a session cookie be forged, replayed, stretched? Does demoting a user take effect on the next click, or at the next login?

Most of it held. Forged session tokens were rejected in all five variants I tried. The visibility cones held against real data. Asset credentials never left the server.

The finding that mattered was not in the application at all.

## The keys were in the repository

The database layer runs locally in Docker: Postgres, PostgREST, a small gateway. Its configuration file held the JWT secret, the service key and the database password. That file was committed to the repository. Next to the values sat a comment: "demo keys, valid for local use only".

Read that comment from the other side. Every installation that never changed those values — realistically, all of them — shared one set of keys, published on GitHub. And the service key bypasses the application's access control by design: it is how the backend talks to the database. With it I could read every user's password hash, and the API accepted writes.

Bound to localhost, yes. But localhost is reachable by every process on the machine, and by any web page open in the browser of the person sitting at it: the REST layer answered requests from any origin.

Nobody decided to ship shared secrets. It happened the way it usually does: a demo setup that worked, a comment to reassure whoever came next, and a default nobody would ever change, because it never asked to be changed.

**A comment is documentation. It is not a control.** If the safe path depends on someone reading a comment and acting on it, the unsafe path is the default.

## Fixing it was the easy part

Generating random secrets on first start is a few dozen lines of code. The real work was the installations already out there.

They had to be recognised without putting the public secret back into the code, so the setup compares a SHA-256 fingerprint of the old values, never the values themselves. They had to migrate without anyone reading release notes, so it happens on the next start. And their data had to stay exactly where it was.

Then Postgres taught me something. The image applies its password only when the data volume is first created. On an existing volume, changing the configuration changes nothing. The application would have moved to the new password while the database kept accepting the old, public one — for all nine login roles, the superuser included.

So the setup now resets every role that can log in, through the container's local socket, so that it works whatever the old password was. Then it restarts everything that connects with it — including a gateway that, it turned out, keeps pointing at a container that no longer exists.

**Rotating a secret means changing it everywhere it is accepted, not everywhere it is written.**

## The test that could not fail

To prove the rotation worked, I connected to the database with the old password. It was accepted. Every role, every time.

For a minute it looked as if nothing had changed. Something had — my test was wrong. I was connecting from inside the container, where Postgres trusts local connections without checking any password at all. From there, every password is correct.

Tested from the host, through the published port, the way a real client arrives: the old password was rejected on all nine roles, and the new one accepted.

**A test that cannot fail tells you nothing. Check which side of the door you are knocking from.**

## What "stable" means here

v1.0.79 is out, without "-beta". Every installation now generates its own keys, older ones migrate on their own, and "update and restart" is the whole procedure.

Stable does not mean finished. The security pass found other, smaller things. They are being fixed, and they will be described when they are closed, not before: announcing an open weakness helps exactly one kind of reader.

What it does mean is narrower and more useful. I trust the foundations enough to stop hiding behind a label, and when I find something, it goes in the release notes.

## If you ship software people install themselves

1. **Your defaults are your security posture.** Most users will never change them. Design for that, not for the careful few.
2. **Secrets must be born on the machine that uses them.** Anything in a repository becomes public sooner or later.
3. **The migration is part of the fix.** A patch that protects new installations and leaves existing ones exposed has fixed the brochure.
4. **Test from where the attacker stands.** A check run from a privileged position proves only that you are privileged.

VUL.SCAN.O is self-hosted and Apache-2.0, uses local AI through Ollama, and sends no personal data in prompts. Code and release notes: github.com/daniloritarossi/vul.scan.o

---

## Italiano

### Titolo

«Chiavi demo, solo per uso locale»: il commento che consegnava il database di ogni installazione

### Sottotitolo

Cosa ho trovato attaccando il mio progetto prima di chiamarlo stabile — e quattro lezioni per chi distribuisce software che altri installano da sé.

### Corpo

Per mesi VUL.SCAN.O ha portato il suffisso «-beta». È una piattaforma di vulnerability management open source e self-hosted: raccoglie i finding, ne segue il ciclo di vita e tiene un registro di audit a prova di manomissione. L'etichetta era un posto comodo in cui stare. Beta vuol dire «non prendermi in parola».

Prima di toglierla ho fatto quello che il prodotto chiede ai suoi utenti: l'ho guardato con gli occhi di chi attacca.

## Sei ruoli, un risultato scomodo

L'applicazione ha sei ruoli, dall'admin che configura tutto allo stakeholder che vede in sola lettura i propri server e nient'altro. Il test li ha coperti tutti, più il visitatore anonimo. Ogni ruolo arriva solo dove deve? Il responsabile di reparto vede solo i suoi host, su ognuno dei sedici endpoint di lettura? Un cookie di sessione si può falsificare, riusare, allungare? Se degrado un utente, l'effetto arriva al clic successivo o al prossimo login?

Quasi tutto ha retto. I token di sessione falsificati sono stati respinti in tutte e cinque le varianti provate. I coni di visibilità hanno tenuto sui dati reali. Le credenziali degli asset non sono mai uscite dal server.

Il problema che contava non stava nell'applicazione.

## Le chiavi erano nel repository

Il database gira in locale su Docker: Postgres, PostgREST, un piccolo gateway. Il suo file di configurazione conteneva il JWT secret, la service key e la password del database. Quel file era nel repository. Accanto ai valori, un commento: «chiavi demo, valide solo per uso locale».

Leggete quel commento dall'altra parte. Ogni installazione che non aveva cambiato quei valori — cioè, realisticamente, tutte — condivideva lo stesso mazzo di chiavi, pubblicato su GitHub. E la service key scavalca per costruzione il controllo accessi dell'applicazione: è il modo in cui il backend parla col database. Con quella potevo leggere l'hash della password di ogni utente, e l'API accettava anche le scritture.

Esposto solo su localhost, certo. Ma localhost lo raggiunge ogni processo della macchina, e qualunque pagina web aperta nel browser di chi ci lavora: lo strato REST rispondeva a richieste da qualsiasi origine.

Nessuno ha deciso di distribuire segreti condivisi. È successo come succede di solito: una configurazione demo che funzionava, un commento per rassicurare chi veniva dopo, e un default che nessuno avrebbe mai cambiato, perché non chiedeva di essere cambiato.

**Un commento è documentazione. Non è un controllo.** Se la strada sicura dipende da qualcuno che legge un commento e agisce di conseguenza, la strada insicura è il default.

## Correggere era la parte facile

Generare segreti casuali al primo avvio sono poche decine di righe. Il lavoro vero erano le installazioni già in giro.

Andavano riconosciute senza rimettere il segreto pubblico nel codice: il setup confronta un'impronta SHA-256 dei vecchi valori, mai i valori. Dovevano migrare senza che qualcuno leggesse le note di rilascio: succede al primo avvio successivo. E i dati dovevano restare esattamente dov'erano.

Poi Postgres mi ha insegnato una cosa. L'immagine applica la password solo quando crea il volume dei dati. Su un volume esistente, cambiare la configurazione non cambia niente. L'applicazione sarebbe passata alla password nuova, e il database avrebbe continuato ad accettare quella vecchia, pubblica — per tutti e nove i ruoli con login, superuser compreso.

Così il setup ora reimposta ogni ruolo che può autenticarsi, dal socket locale del container, in modo che funzioni qualunque fosse la password precedente. Poi riavvia tutto ciò che si collega con quella password — compreso un gateway che, si è scoperto, continuava a puntare a un container che non esisteva più.

**Ruotare un segreto vuol dire cambiarlo ovunque viene accettato, non ovunque è scritto.**

## Il test che non poteva fallire

Per dimostrare che la rotazione aveva funzionato, mi sono collegato al database con la vecchia password. Accettata. Ogni ruolo, ogni volta.

Per un minuto è sembrato che non fosse cambiato niente. Era cambiato — era sbagliato il mio test. Mi collegavo da dentro il container, dove Postgres si fida delle connessioni locali senza controllare alcuna password. Da lì, qualsiasi password è giusta.

Rifatto dall'host, attraverso la porta pubblicata, da dove arriva un client vero: vecchia password respinta su tutti e nove i ruoli, nuova password accettata.

**Un test che non può fallire non dice niente. Controllate da quale lato della porta state bussando.**

## Cosa vuol dire «stabile» qui

La v1.0.79 è uscita, senza «-beta». Ogni installazione genera le proprie chiavi, quelle vecchie migrano da sole, e «aggiorna e riavvia» è tutta la procedura.

Stabile non vuol dire finito. Il test di sicurezza ha trovato altre cose, più piccole. Le sto correggendo, e le racconterò quando saranno chiuse, non prima: annunciare una debolezza ancora aperta aiuta un solo tipo di lettore.

Vuol dire una cosa più stretta e più utile. Mi fido abbastanza delle fondamenta da smettere di ripararmi dietro un'etichetta, e quando trovo qualcosa, finisce nelle note di rilascio.

## Se distribuite software che altri installano da sé

1. **I vostri default sono la vostra postura di sicurezza.** La maggior parte degli utenti non li cambierà mai. Progettate per loro, non per i pochi attenti.
2. **I segreti devono nascere sulla macchina che li usa.** Tutto quello che sta in un repository, prima o poi, è pubblico.
3. **La migrazione fa parte della correzione.** Una patch che protegge le installazioni nuove e lascia esposte quelle esistenti ha corretto la brochure.
4. **Testate da dove sta chi attacca.** Una verifica fatta da una posizione privilegiata dimostra solo che siete privilegiati.

VUL.SCAN.O è self-hosted e Apache-2.0, usa AI locale tramite Ollama e non manda dati personali nei prompt. Codice e note di rilascio: github.com/daniloritarossi/vul.scan.o
