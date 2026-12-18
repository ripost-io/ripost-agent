# ripost-agent

Agent [Ripost](https://ripost.io) pour Kubernetes. Il lit l'état de votre cluster et envoie à Ripost ce qui demande votre attention. Ripost le trie, l'explique et vous alerte.

- **État du cluster** : conteneurs arrêtés pour dépassement mémoire, redémarrages en boucle, images introuvables, déploiements sans réplique, tâches planifiées en échec, mémoire proche de la limite.
- **Posture** : conteneurs sans limites ou sans sonde de vie, images hors de vos registres, certificats TLS non renouvelés.
- **Failles des images en service**, lues dans les rapports de [Trivy Operator](https://github.com/aquasecurity/trivy-operator) s'il est installé.
- **Alertes [Falco](https://falco.org)**, reçues de falcosidekick.
- **Erreurs de vos applications**, par leur SDK Sentry (il suffit de changer de DSN) ou par `POST /logs`, nettoyées avant envoi.
- **Événements de sécurité de vos applications** (`POST /security-events`) : connexions, refus d'accès, leurres touchés…
- **Attaques web**, lues dans les journaux d'accès de votre ingress (traefik, ingress-nginx) : sondes de scanners (`.env`, `.git`, `wp-admin`, `phpunit`…), rafales de 404, et motifs que vous déclarez dans les journaux de vos applications.

## Ce que l'agent peut faire, et ne peut pas faire

- La liaison est **sortante uniquement** : l'agent appelle Ripost en HTTPS avec son jeton. Ripost ne se connecte jamais à votre cluster.
- Son rôle Kubernetes est en **lecture seule**, limité aux objets qu'il lit (`chart/ripost-agent/templates/rbac.yaml`). Il ne lit jamais les Secrets. Il ne lit les journaux des pods que dans les espaces de noms que vous déclarez (`accessLogs`, `logPatterns`).
- Par défaut, rien n'est modifié dans votre cluster. Une action n'est possible que si vous l'activez (`actions`), et Ripost ne peut qu'approuver une action que l'agent a lui-même proposée : il ne peut ni en inventer une, ni en changer la cible.
- **Filtrage avant envoi** : pour une erreur, ne sortent ni le corps des requêtes, ni les valeurs saisies, ni les variables locales, ni les paramètres SQL, ni les arguments des tâches, ni la chaîne de requête des URL ; les secrets sont masqués et les chaînes entre guillemets des messages d'exception aussi. Pour une alerte Falco, seuls quelques champs sortent (espace de noms, pod, conteneur, image, processus, adresse et port distants). Ne sortent jamais la ligne de commande, les arguments, les chemins de fichiers ni le message complet de Falco. Pour une faille d'image, seule la règle détectée sort, jamais la valeur d'un secret. Des journaux de l'ingress ne sortent que des comptes par tranche de 10 minutes : adresse, agent utilisateur, nombre de requêtes et quelques chemins sans chaîne de requête. D'un événement Sentry ne sortent ni l'utilisateur (sauf son identifiant), ni les cookies, ni le corps, ni les variables locales, ni les fils d'Ariane.

## Installation

Créez l'agent dans Ripost (fiche de l'application, onglet Sécurité). Le jeton (`ra_…`) n'est affiché qu'une fois.

```sh
helm install ripost-agent oci://ghcr.io/ripost-io/charts/ripost-agent \
  --namespace ripost-agent --create-namespace \
  --set ripost.token=ra_... \
  --set cluster=production
```

Réglages utiles (`chart/ripost-agent/values.yaml`) :

| Réglage | Rôle |
|---|---|
| `namespaces` / `excludeNamespaces` | Espaces de noms suivis (par défaut : tous sauf ceux du système) |
| `registries` | Préfixes de vos registres d'images ; une image venue d'ailleurs est signalée |
| `noProbeAnnotations` | Annotations qui assument l'absence de sonde de vie (en plus de `ripost.io/no-probe`) |
| `ripost.existingSecret` | Secret contenant le jeton (clé `token`) plutôt que de le passer à Helm |
| `falco.namespaces`, `falco.token` | Qui peut envoyer des alertes Falco à l'agent |
| `apps.namespaces`, `apps.token` | Qui peut envoyer erreurs et événements de sécurité à l'agent |
| `accessLogs.sources` | Pods de l'ingress dont l'agent lit les journaux d'accès |
| `logPatterns` | Motifs cherchés dans les journaux de vos applications |
| `errorHooks` | Applications prévenues d'une erreur reçue (assistant de support…) |
| Clé `honeypot-token` du Secret | Ouvre `POST /honeypot` aux visites du piège de votre application (en-tête `X-Honeypot-Token`) |
| `networkPolicy.extraEgressPorts` | Ports de sortie en plus de 443 et 6443 (agent dans le même cluster que Ripost, adresse interne) |
| `reflexes` | Réflexes évalués dans le cluster : bannir une IP, redémarrer, relever la mémoire, relancer une tâche, appeler une action de l'application ; en `observation` (l'agent dit ce qu'il aurait fait), `validation` (il propose, vous approuvez dans Ripost) ou `auto` |
| `actions` | Actions que les réflexes peuvent exécuter, toutes désactivées par défaut ; chacune crée son propre rôle Kubernetes, et rien de plus |
| `fallback.webhooks` | Webhooks Slack prévenus par l'agent lui-même si Ripost ne reçoit plus rien depuis 15 min |

### Lire les erreurs depuis vos applications

L'agent relaie en lecture les erreurs de son site : `GET /errors/<error_id>` (une erreur, par l'identifiant envoyé par votre application) et `GET /errors?user_id=…&minutes=240&limit=10` (erreurs récentes d'un utilisateur). Même jeton que pour l'envoi (`apps.token`, en-tête `X-Ripost-Token`). Pratique pour un assistant de support qui doit savoir ce qui vient d'arriver à un utilisateur.

### Lire les journaux de l'ingress

```yaml
accessLogs:
  sources:
    # k3s (traefik, journal d'accès activé par --accesslog=true)
    - {namespace: kube-system, selector: app.kubernetes.io/name=traefik}
    # ingress-nginx
    # - {namespace: ingress-nginx, selector: app.kubernetes.io/component=controller}
logPatterns:
  - name: nextjs-server-action
    namespace: web
    selector: app=site
    match: "Server Reference ID did not match"
    event_type: SERVER_ACTION_PROBE
```

Format attendu : Common ou Combined Log Format (celui de traefik par défaut et d'ingress-nginx).

### Envoyer les erreurs avec un SDK Sentry

Gardez votre SDK Sentry et changez seulement de DSN. La clé du DSN est `apps.token` :

```
SENTRY_DSN=http://<apps.token>@ripost-agent.ripost-agent.svc:8080/1
```

Seuls les événements d'erreur sont lus (pas les transactions, sessions ni replays). L'espace de noms de l'application doit figurer dans `apps.namespaces`.

### Brancher Falco

Dans les valeurs de falcosidekick, ajoutez une sortie vers l'agent (la sortie existante reste en place) :

```yaml
falcosidekick:
  config:
    cloudevents:
      address: http://ripost-agent.ripost-agent.svc:8080/falco
      minimumpriority: notice
      extensions: ""
```

Si vous avez réglé `falco.token`, falcosidekick doit présenter l'en-tête `X-Ripost-Token`. Avec la sortie `webhook`, utilisez `customHeaders: "X-Ripost-Token:<jeton>"`.

## Développement

```sh
python -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest -q
```

## Licence

MIT, © CG Insights (Ripost).
