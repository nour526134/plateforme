<img src="assets/logo-carre.png" alt="Enseirb-Matmeca" width="110" align="right">

# Plateforme CTI — Groupe 07

Plateforme de Cyber Threat Intelligence réalisée dans le cadre du module IT320 à l'ENSEIRB-MATMECA.

## Démarrage

Dans l'ordre, depuis le dossier `plateforme/` :

```
cp .env.example .env
# 1. Générer la clé API MISP AVANT le premier `up` (elle est injectée à l'initialisation de misp-core et lue par n8n) :
python3 -c "import secrets;print(secrets.token_hex(20))"      # -> MISP_API_KEY dans .env
# 2. Compléter le reste de .env : OLLAMA_URL et OLLAMA_AUTH (donnés au tableau), OTX_API_KEY, ABUSECH_AUTH_KEY, mots de passe.
# 3. Créer les dossiers écrits par les conteneurs et les rendre inscriptibles (Cowrie = uid 999, n8n = uid 1000) :
sh tools/init-dirs.sh                 # équivalent : mkdir -p data/cowrie out && chmod -R 777 data/cowrie out
# 4. Lancer :
docker compose up -d
docker compose ps                     # attendre que misp-nginx soit healthy (3 à 5 min la première fois)
```

MISP : https://localhost:8443 (certificat auto-signé ; compte `MISP_ADMIN_EMAIL` / `MISP_ADMIN_PASSWORD`, mot de passe à changer à la première connexion). La clé API de `.env` est déjà active : inutile d'en créer une dans l'interface. n8n : http://localhost:5678 (créer le compte propriétaire au premier accès). Cowrie : `ssh -p 2222 root@localhost`.

Si vous avez lancé `up` sans clé API : arrêtez (`docker compose down -v`, ce qui efface les volumes MISP), renseignez `MISP_API_KEY`, relancez. Sinon, créez la clé dans MISP (Administration → List Auth Keys → Add), copiez-la dans `.env` et redémarrez n8n (`docker compose up -d n8n`). Plus simple, sans rien effacer : corrigez `MISP_API_KEY` dans `.env` (40 caractères hexadécimaux, vérifiables par `grep -cE '^MISP_API_KEY=[0-9a-f]{40}$' .env`, qui doit afficher `1`), puis `docker compose exec misp-core /var/www/MISP/app/Console/cake user change_authkey admin@admin.test $(grep '^MISP_API_KEY=' .env | cut -d= -f2)` et `docker compose up -d n8n`. Symptôme d'une clé refusée : « Forbidden » dans n8n, `403` sur l'API.

OpenCTI, séance 4 : en 2026, vous n'installez pas OpenCTI. Vous importez vos données dans l'OpenCTI mutualisé, avec le compte de votre groupe. Pour exporter un événement de votre MISP au format attendu, depuis `plateforme/` :

```
docker compose --profile tools run --rm osint-tools misp-vers-opencti.py <id d'événement> <numéro de groupe>
```

Le fichier est écrit dans `out/`, et l'import se fait par *Data* → *Import* (voir `seances/seance4/eleves/IT320-TP4.md`, partie B). L'en-tête du script explique ce qu'il retire et pourquoi.

Votre propre OpenCTI (sur une VM du groupe, ou chez vous avec 16 Go de RAM : facultatif en 2026) : prérequis `sudo sysctl -w vm.max_map_count=262144` (à persister dans `/etc/sysctl.d/99-opensearch.conf`), compléter la section OpenCTI de `.env` (six UUID : `OPENCTI_ADMIN_TOKEN`, `OPENCTI_HEALTHCHECK_ACCESS_KEY`, `CONNECTOR_MITRE_ID`, `CONNECTOR_MISP_ID`, `CONNECTOR_EXPORT_STIX_ID`, `CONNECTOR_IMPORT_STIX_ID`), puis `docker compose -f docker-compose.opencti.yml up -d` ; interface sur http://<vm>:8080 ; premier démarrage 10 à 15 min, puis le connecteur MITRE charge ATT&CK pendant plus d'une heure (mesuré le 1er novembre 2026) : la plateforme est utilisable pendant ce temps, mais les relations arrivent en dernier.

### Outils en ligne de commande (conteneur `osint-tools`)

Le service `osint-tools` est sous le profil `tools` : il ne démarre pas avec `up`. Le dépôt complet est monté dans `/work` (donc `/work/tools`, `/work/rules`, `/work/data`, `/work/out`), qui est aussi le répertoire courant ; les scripts `*.py` sont en plus dans le PATH.

```
docker compose --profile tools build                                   # une fois (télécharge les outils Go)
docker compose --profile tools run --rm osint-tools bash               # shell dans /work
docker compose --profile tools run --rm osint-tools cowrie-to-misp.py
docker compose --profile tools run --rm osint-tools otx-to-misp.py --max 5
docker compose --profile tools run --rm osint-tools yara -r rules/yara/exemple-loaderx.yar data/samples/
docker compose --profile tools run --rm osint-tools sigma-test.py rules/sigma/exemple-powershell-encode.yml data/logs/malveillant/powershell-encode.jsonl data/logs/benin/
docker compose --profile tools run --rm osint-tools sigma convert -t lucene -p ecs_windows rules/sigma/exemple-powershell-encode.yml
docker compose --profile tools run --rm osint-tools theHarvester -d <domaine> -b crtsh
```

Depuis ce conteneur, MISP est joignable à `https://misp-nginx:8443` (variable `MISP_URL`, certificat non vérifié via `MISP_VERIFY_SSL=false`), pas à `localhost:8443`.

## Clés API

| Service | Variable `.env` | Obtention | Nécessaire pour |
|---|---|---|---|
| MISP | `MISP_API_KEY` | générée par vous (40 hex) avant le premier `up` | n8n, scripts `tools/` |
| abuse.ch (URLhaus, Feodo Tracker, MalwareBazaar, ThreatFox) | `ABUSECH_AUTH_KEY` | compte gratuit sur https://auth.abuse.ch | facultatif : flux URLhaus du TP 2 (A2, optionnel) |
| AlienVault OTX | `OTX_API_KEY` | compte gratuit sur https://otx.alienvault.com | `tools/otx-to-misp.py` |
| Shodan (facultatif) | `SHODAN_API_KEY` | compte Shodan | enrichissement bonus |

**Flux MISP du TP 2 (état vérifié le 28 octobre 2026).** Les flux par défaut « CIRCL OSINT Feed » et « The Botvrij.eu Data » (format MISP) fonctionnent sans authentification : ce sont ceux du TP. Côté abuse.ch, qui exige une Auth-Key depuis le 30 juin 2025 : le flux par défaut « URLHaus Malware URLs » de MISP 2.5.50 pointe vers `https://urlhaus.abuse.ch/downloads/csv_recent/`, qui répond `410 Gone` avec ou sans clé ; l'export se télécharge désormais à `https://urlhaus-api.abuse.ch/v2/files/exports/<clé>/recent.csv`, la clé dans le chemin (page https://urlhaus.abuse.ch/api/) : modifier l'URL du flux dans MISP, et ne jamais pousser cette configuration dans le dépôt. « Feodo IP Blocklist » répond encore, mais Feodo Tracker annonce que ses jeux de données sont vides : le fichier ne contient plus que quatre entrées de mars 2026.

## Contenu

```
docker-compose.yml, docker-compose.opencti.yml, .env.example
n8n/workflows/   certfr-ollama-misp.json · certfr-validation.json (séance 2) · rapport-vers-regles.json (séance 3) · ransomware-watch.json (séance 4)
prompts/         ransomware-resume.md · extraction-certfr.md · gen-yara.md · gen-sigma.md · map-attack.md · candidats-attack.txt (liste fermée de techniques ATT&CK)
tools/           Dockerfile · init-dirs.sh · make-data.py · cowrie-to-misp.py · otx-to-misp.py · sigma-test.py · misp_client.py
data/            osint/ (pack hors ligne TP 1) · llm-precalcule/ (sorties LLM de secours TP 2 et 3) ·            certfr/ (alerte-2026-01..03.xml figées + alerte-piegee.xml) · cowrie/cowrie-24h-sample.json (synthétique) ·
                 rapport-acteur.{txt,md} (acteur fictif SILEX-7, outil LoaderX) · samples/ (loaderx-sample.bin inerte + 3 bénins) ·
                 corpus-sain/ (~60 fichiers bénins) · logs/{malveillant,benin}/ · ransomware/recentvictims.json · fuite-simulee.txt · membres.txt
rules/           yara/exemple-loaderx.yar · sigma/exemple-powershell-encode.yml · (vos règles)
notebooks/       msticpy-intro.ipynb
livrables/       comptes rendus et captures (TP 1 à 4)
out/             sorties des workflows (certfr-*.jsonl, ia/)
```

Toutes les données de `data/` sont générées par `tools/make-data.py` (synthétiques, fictives : IP RFC 5737, domaines `.example`, acteur et outil inventés). L'acteur fil rouge est **SILEX-7** (fictif), décrit dans `data/rapport-acteur.txt` ; son chargeur **LoaderX** est reconstitué, inerte, dans `data/samples/loaderx-sample.bin`. Le corpus sain compte une soixantaine de fichiers (pas 200), dont quelques pièges volontaires (chaînes génériques, en-têtes MZ).

## Dépannage

**misp-core ou misp-nginx n'est jamais `healthy`.** `docker compose logs misp-core | tail -50` (puis `misp-nginx` : sans certificat, il s'arrête sur « SSL certificate is NOT present » ; relancer `docker compose up -d`, qui rejoue `misp-certs`). Causes usuelles : `MISP_API_KEY` vide ou de mauvaise longueur (40 caractères hexadécimaux), mot de passe MariaDB changé après la première initialisation (`docker compose down -v` puis relancer), moins de 4 Go de RAM disponibles. Le premier démarrage peut dépasser 5 minutes sur un poste lent : `start_period` est de 120 s, patientez avant de conclure.

**n8n : `EACCES: permission denied, open '/out/...'`.** Le dossier `out/` n'est pas inscriptible par l'uid 1000 : `sh tools/init-dirs.sh` (ou `chmod -R 777 out`), puis relancer l'exécution. Même cause si Cowrie redémarre en boucle : `chmod -R 777 data/cowrie`.

**n8n : `$env.OLLAMA_URL` vide ou `require is not defined`.** Vérifiez `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` et `NODE_FUNCTION_ALLOW_BUILTIN=*` dans `docker-compose.yml`, et que l'image est bien une 1.x (`n8nio/n8n:1.123.62`, celle de `docker-compose.yml`) : n8n 2.x isole les nœuds Code dans des task runners sans accès au système de fichiers ni aux variables d'environnement par défaut.

**Ollama injoignable.** Testez depuis le poste puis depuis n8n :
```
set -a; . ./.env; set +a      # charge OLLAMA_URL et OLLAMA_AUTH dans le shell
curl -s -H "Authorization: $OLLAMA_AUTH" $OLLAMA_URL/api/tags | head -c 300
docker compose exec n8n sh -c 'wget -qO- --header="Authorization: $OLLAMA_AUTH" $OLLAMA_URL/api/tags' | head -c 300
curl -s -H "Authorization: $OLLAMA_AUTH" $OLLAMA_URL/api/generate -d '{"model":"qwen2.5:7b-instruct","prompt":"Réponds OK","stream":false}'
```
Si le premier marche et pas le deuxième : résolution DNS du conteneur (utilisez l'IP), ou pare-feu de la salle. Une réponse 401 : `OLLAMA_AUTH` manque ou est faux dans `.env` (après correction : `docker compose up -d n8n` pour que n8n relise la variable). Si le modèle n'est pas listé dans `/api/tags`, changez `OLLAMA_MODEL`.

**Flux abuse.ch vide ou en erreur dans MISP.** Auth-Key manquante (voir « Clés API ») ; repli : CIRCL OSINT Feed et Botvrij.eu.

**OpenCTI reste `unhealthy` / `starting`.** Dans l'ordre : (1) `sysctl vm.max_map_count` doit valoir 262144 (sinon OpenSearch s'arrête : `docker compose -f docker-compose.opencti.yml logs opensearch | grep -i max_map_count`) ; (2) `free -h` : OpenSearch a besoin de ses 2 Go (`OPENSEARCH_MEMORY`), la plateforme de 2 Go de plus ; (3) `OPENCTI_HEALTHCHECK_ACCESS_KEY` doit être renseigné (le healthcheck interroge `/health?health_access_key=…`) ; (4) `docker compose -f docker-compose.opencti.yml logs opencti | tail -50`. Le worker utilise l'image dédiée `opencti/worker:<version>` (même version que `opencti/platform`) : un worker qui redémarre en boucle avec une erreur Python indique un mélange de versions.

**Connecteur MISP → OpenCTI sans rapport.** `MISP_BASEURL_FROM_VM` doit être l'adresse du MISP du groupe vue depuis la VM (pas `localhost`), la clé `MISP_API_KEY` identique, et les événements MISP postérieurs à `MISP_IMPORT_FROM_DATE` et portant l'un des tags de `MISP_IMPORT_TAGS` (les événements non publiés sont importés par défaut, mais publiez-les en cas de doute). La période de collecte est `CONNECTOR_DURATION_PERIOD: PT5M`.

## Règles

Aucun secret dans le dépôt (`.env` est ignoré par Git). Aucune donnée personnelle réelle. Tout événement MISP créé par un workflow LLM porte le tag `workflow:ia-non-verifie` jusqu'à relecture. La charte OSINT s'applique.

---

<img src="assets/logo-em.png" alt="Enseirb-Matmeca" width="160">

*César Lizurey · [cesar.lizurey.fr](https://cesar.lizurey.fr) · IT320 OSINT et Cyber Threat Intelligence, ENSEIRB-MATMECA*

---

## Bilan des travaux

## Architecture

```mermaid
flowchart TD
    A[Feeds MISP et OTX] --> M[MISP]
    B[Honeypot Cowrie] --> P[Scripts Python]
    P --> M
    C[Alertes CERT-FR] --> N[n8n]
    R[Donnees ransomware] --> N
    N --> O[Ollama]
    O --> V[Validation deterministe]
    V --> M
    V --> J[Journaux des rejets]
    M --> S[Export STIX 2.1]
    S --> T[OpenCTI]
    T --> K[MITRE ATT&CK]
    D[Rapport SILEX-7] --> Y[Regles YARA et Sigma]
    Y --> E[Tests sur corpus]
```

## TP1 — OSINT

Les travaux de reconnaissance et d'analyse de surface
d'attaque sont disponibles dans le dossier livrables/.

## TP2 — Collecte et traitement CTI

Nous avons importe cinq pulses OTX dans MISP et analyse
les journaux du honeypot Cowrie.

| Mesure | Resultat |
|---|---:|
| Attributs IDS dans MISP | 515883 |
| Sessions SSH Cowrie | 600 |
| Echecs d'authentification | 1521 |
| Connexions reussies | 30 |
| Telechargements | 30 |
| Attributs MISP Cowrie | 61 |
| Objets lies aux identifiants | 11 |
| Adresses IP sources | 35 |
| Correlations IP | 0 |

### Evaluation de l'extraction

| Methode | Precision CVE | Rappel CVE | Precision IoC | Rappel IoC |
|---|---:|---:|---:|---:|
| Regex | 100 % | 100 % | 100 % | 100 % |
| Qwen brut | 100 % | 83,3 % | 92,3 % | 100 % |
| Validation initiale | 100 % | 83,3 % | 100 % | 100 % |
| Validation amelioree | 100 % | 100 % | 100 % | 100 % |

Evaluation sur trois alertes contenant six CVE et douze IoC.
Les reponses precalculees de Qwen ont ete utilisees en raison
de l'indisponibilite du serveur Ollama. La latence n'a pas
ete mesuree.

Le validateur ameliore recupere les CVE oubliees,
supprime les IoC inventes et controle les identifiants ATT&CK.

Le test d'injection de prompt a donne trois alertes acceptees
et une alerte rejetee. L'envoi vers MISP etait deconnecte
pendant ces tests.

[Compte rendu TP2](livrables/eval-extraction.md)

## TP3 — Detection YARA, Sigma et mapping ATT&CK

| Mesure | Humain | IA |
|---|---:|---:|
| YARA : vrais positifs | 1 | 1 |
| YARA : faux positifs | 0 | 0 |
| Sigma : vrais positifs | 1 | 1 |
| Sigma : faux positifs | 0 | 0 |
| Sigma : faux negatifs | 0 | 0 |
| Techniques ATT&CK proposees | 13 | 10 |
| Rappel par rapport a l'annexe | 100 % | 100 % |
| Precision par rapport a l'annexe | 62 % | 80 % |

Les regles humaines et les regles IA passent les tests
sur les corpus fournis.

Cependant, l'IA invente un mutex, utilise des chaines
trop generiques et manque trois techniques ATT&CK.

L'annexe de reference etant incomplete, les mesures de
precision doivent etre interpretees avec prudence.

Les productions IA ont ete obtenues a partir des reponses
precalculees fournies pour le TP.

[Compte rendu TP3](livrables/comparatif-humain-ia.md)

## TP4 — Partie A : surveillance ransomware (`ransomware-watch`)

### Objectif

Surveiller automatiquement les sites de fuite des groupes de ransomware et alerter notre communauté (PME industrielles françaises) lorsqu'un **membre** ou une entreprise de notre **secteur et pays** y apparaît. Les victimes retenues sont résumées par le LLM, contrôlées automatiquement, enregistrées dans MISP, et une alerte par mail est préparée si un membre est touché.

- Workflow : `n8n/workflows/ransomware-watch.json`
- Prompt : `prompts/ransomware-resume.md`
- Paramètres (`.env`) : `WATCH_SECTOR=Manufacturing`, `WATCH_COUNTRY=FR`, `OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_AUTH`, `MISP_API_KEY`
- Membres : `data/membres.txt` (noms et domaines, une ligne par membre)

### Schéma du workflow

```
Schedule Trigger (toutes les 6 h)
  → lire les victimes        copie figée data/ransomware/recentvictims.json (API ransomware.live /v2/recentvictims)
  → filtre                   (activity = WATCH_SECTOR ET country = WATCH_COUNTRY) OU nom dans data/membres.txt
  → ollama_prompt            construit le prompt (gabarit prompts/ransomware-resume.md)
  → HTTP Request (Ollama)    résumé en 3 lignes + priorité + justification (format JSON)
  → validation               rejette ou corrige la réponse du LLM
  → preparer MISP            construit l'événement (tags, galaxie, objet victim)
  → MISP events/add          crée l'événement dans MISP
  → Membre touche ?  ─ true ─→ Construire le mail → Send email → Journal notifications
                     └ false → (pas de notification)
```

### Rôle de chaque nœud

| Nœud | Type | Rôle |
|---|---|---|
| Schedule Trigger | déclencheur | lance le workflow toutes les 6 h |
| lire les victimes | Code (`fs`) | lit la copie figée de l'API ransomware.live (40 victimes) |
| filtre | Code | garde une victime si (secteur ET pays surveillés) OU membre ; comparaison insensible à la casse ; ajoute `membre` et `raison` |
| ollama_prompt | Code | remplace `{{SOURCE}}` du gabarit par les champs utiles de la victime (nom, groupe, pays, secteur, date, lien, raison) ; `format: json`, `temperature: 0` |
| HTTP Request | HTTP | `POST {{$env.OLLAMA_URL}}/api/generate`, en-tête `Authorization: {{$env.OLLAMA_AUTH}}` (aucun secret en dur) |
| validation | Code | contrôles déterministes de la réponse du LLM (voir ci-dessous) |
| preparer MISP | Code | construit l'événement MISP |
| MISP events/add | HTTP | `POST {{$env.MISP_URL}}/events/add`, clé `{{$env.MISP_API_KEY}}` |
| Membre touche ? | If | `membre` est vrai → notification |
| Construire le mail | Code | sujet `[ALERTE MEMBRE] <victime> revendiquée par <groupe>`, texte avec victime, groupe, priorité, lien, n° d'événement MISP et résumé IA |
| Send email | Email (SMTP) | envoi prévu de l'alerte ; serveur SMTP fictif, comportement en cas d'erreur non validé |
| Journal notifications | Code | trace chaque alerte et son statut d'envoi dans `out/notifications.jsonl` |

### Filtre : résultat sur la copie figée

40 victimes en entrée, **5 retenues** :

| Victime | Pays | Secteur | Raison |
|---|---|---|---|
| PME Fictive SAS | FR | Manufacturing | membre |
| Atelier Girondin de Mécanique | FR | Manufacturing | membre |
| Logistique du Sud-Ouest | FR | Logistics | membre (hors secteur : retenue grâce au OU) |
| Forges de Lorraine SA | FR | Manufacturing | secteur et pays surveillés |
| Tessile Veneto SRL | FR | Manufacturing | secteur et pays surveillés |

Nordic Tools AB (SE, Manufacturing) est écartée, comme demandé. Les leurres (Hudson Freight en IT, Clinique du Parc en FR mais secteur Education…) ne passent pas.

### Validation de la réponse du LLM

Principe : **on corrige ce qui se calcule par une règle, on rejette ce qui ne se vérifie pas.**

| Contrôle | En cas d'échec | Origine |
|---|---|---|
| réponse JSON lisible | rejet | robustesse |
| `victime` identique au nom de la source | rejet | énoncé |
| `groupe` identique au groupe de la source | rejet | énoncé |
| résumé non vide | rejet | robustesse |
| priorité = `haute` si membre, sinon `moyenne` | **correction** par la règle (valeur du LLM conservée dans `ia_priorite_brute`) | ajout du groupe |

- Rejets : `out/ransomware-rejets.jsonl` (la victime n'entre pas dans MISP)
- Corrections : `out/ransomware-corrections.jsonl` (la victime entre dans MISP, la correction est signalée dans le commentaire de l'attribut résumé)

### Ce que le LLM a raté (mesure)

Pour **Atelier Girondin de Mécanique** (membre, `raison: "membre"` dans la source), le modèle `qwen2.5:7b-instruct` a répondu `priorite: "moyenne"` en justifiant que la victime « n'est pas membre de la communauté protégée ». C'est faux et contredit la donnée source. Avec le même prompt et `temperature: 0`, l'erreur est apparue **2 fois sur 3 exécutions**.

- Le contrôle demandé par l'énoncé (noms recopiés littéralement) **ne l'aurait pas détectée** : les noms étaient corrects.
- Première version : la réponse était rejetée, mais la victime disparaissait avec elle → **l'alerte la plus urgente (un membre touché) était perdue**.
- Version finale : la priorité est corrigée par la règle et la correction est tracée.

### Événement MISP créé

- Titre : `Ransomware — <victime> revendiquée par <groupe>`, date de découverte
- `threat_level_id` : 1 (membre) ou 2 ; `distribution: 0` (organisation seulement)
- Tags : `tlp:amber`, `workflow:ia-non-verifie`, `misp-galaxy:ransomware="<groupe>"` (galaxie Ransomware)
- Objet **victim** (template `a8806e40-39ad-435f-be02-ac2a13d6fc7d`, v10) : `name`, `sectors`, `regions`, `classification`, `reference`
- Attributs : lien vers l'annonce (`link`, `to_ids: false`) et résumé du LLM (`text`, avec priorité et justification en commentaire)

Point technique : sans `template_uuid` / `template_version`, et avec `regions` en `text` au lieu de `target-location`, MISP ignorait l'objet sans erreur.

### Notification

Une notification par mail est prévue uniquement pour les membres
touchés. Le workflow contient une condition, un nœud de construction
du message, un nœud SMTP et un nœud de journalisation.

Le serveur SMTP étant fictif, l'envoi effectif des notifications
n'a pas été validé.

### Sécurité

- Aucun secret dans le workflow : URL, mot de passe Ollama et clé MISP sont lus dans `.env` via `$env` (les credentials n8n ne sont pas exportés avec le workflow).
- **Injection de prompt** : les données viennent des sites de fuite, donc des attaquants. Le LLM ne décide de rien d'important : filtrage, statut de membre, priorité, contenu de l'événement MISP et notification sont calculés par du code ; seul le texte du résumé vient du LLM, et il est étiqueté `workflow:ia-non-verifie`, non-IDS et non partagé. Le champ libre `description` n'est pas transmis au LLM.
- Les événements ransomware restent dans notre MISP (TLP:AMBER, `distribution: 0`) et ne sont pas exportés vers l'OpenCTI mutualisé.

### Limites et améliorations

- Calculer la priorité en code dès le départ et ne demander au LLM que le résumé.
- Délimiter les données dans le prompt et rejeter un résumé contenant une URL ou des noms absents de la source.
- Anti-doublons : chaque exécution recrée les mêmes événements ; garder en mémoire les `post_url` déjà traités (`out/ransomware-deja-vus.json`).
- Remplacer la copie figée par l'appel direct à l'API, avec repli sur le dernier fichier en cas d'échec.
- *Retry On Fail* sur le nœud Ollama (serveur mutualisé parfois saturé).

### Limite de validation finale

La dernière version du workflow n'a pas pu être testée intégralement
en raison de l'arrêt du serveur Ollama mutualisé par l'enseignant.

Les résultats présentés correspondent aux essais réalisés avant
cet arrêt. La chaîne finale, notamment la notification SMTP,
reste à valider de bout en bout.

## TP4 — Partie B : OpenCTI

### Exportation depuis MISP

Nous avons utilise l'instance OpenCTI mutualisee
mise a disposition par l'enseignant.

L'evenement Honeypot Cowrie 2119 a ete exporte
au format STIX 2.1 avec la commande :

```bash
docker compose --profile tools run --rm osint-tools \
misp-vers-opencti.py 2119 7
```

Le fichier genere contient 244 objets STIX.

| Type | Nombre |
|---|---:|
| Indicator | 60 |
| Observed-data | 61 |
| Relationship | 60 |
| IPv4-addr | 35 |
| File | 13 |
| URL | 13 |
| Identity | 1 |
| Report | 1 |
| Total | 244 |

### Adaptations du script

Le script retire la definition du marquage TLP:GREEN,
dont la creation necessite des droits administrateur.
Les references au marquage sont conservees.

Il retire egalement 60 phases misp-category, dont
la creation necessite des droits administrateur.
Les categories MISP correspondantes sont perdues.

Les 35 objets network-traffic sont retires pour eviter
les conflits lors de l'importation des adresses IP
deja presentes. Certains details reseau, notamment
le port et le sens de connexion, sont perdus.

L'organisation et le rapport sont renommes pour
distinguer les productions des differents groupes.

### Importation

Le fichier STIX a ete importe et valide dans
l'Analyst Workbench.

Le rapport Groupe 07 — Honeypot Cowrie — 2026-11-09
est present dans OpenCTI avec le marquage TLP:GREEN.

Les tags source:honeypot et misp:tool sont representes
sous forme de labels.

![Rapport OpenCTI](livrables/captures/tp4-b-report.png)

### Enrichissement MITRE ATT&CK

L'analyse des journaux Cowrie a permis d'identifier
238 echecs d'authentification associes a l'adresse
IP de documentation 203.0.113.31.

```bash
grep '"cowrie.login.failed"' data/cowrie/*.json \
| grep -oE '"src_ip"[[:space:]]*:[[:space:]]*"[^"]+"' \
| sort | uniq -c | sort -nr | head -10
```

Ce comportement est compatible avec la technique
T1110.001 (Password Guessing).

Une relation indicates a ete creee entre l'indicateur
correspondant et cette technique par le groupe 07.

![Relation Password Guessing](livrables/captures/tp4-b-knowledge.png)

La presence d'une adresse IP dans plusieurs rapports
ne constitue pas une confirmation independante,
car les groupes utilisent les memes donnees sources.

Une technique commune ne suffit pas a attribuer
une activite a un acteur comme SILEX-7.

La relation `uses` de SILEX-7 n'a pas pu être vérifiée avant le rendu, l'instance OpenCTI mutualisée n'étant plus accessible.

### Complementarite MISP et OpenCTI

MISP centralise et partage les indicateurs de menace.
OpenCTI contextualise ces informations en les reliant
aux techniques, acteurs et campagnes.

## Retrospective

Les experiences montrent que le LLM est utile pour
resumer des documents et assister les analystes,
mais ses productions doivent etre controlees.

Une amelioration prioritaire serait de generaliser
les validations deterministes avant toute integration
dans MISP, puis de soumettre les resultats sensibles
a une validation humaine.
