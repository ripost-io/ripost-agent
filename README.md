# ripost-agent

Agent [Ripost](https://ripost.io) pour Kubernetes. Il lit l'état de votre cluster et envoie à Ripost ce qui demande votre attention. Ripost le trie, l'explique et vous alerte.

- **État du cluster** : conteneurs arrêtés pour dépassement mémoire, redémarrages en boucle, images introuvables, déploiements sans réplique, tâches planifiées en échec, mémoire proche de la limite.
- **Posture** : conteneurs sans limites ou sans sonde de vie, images hors de vos registres, certificats TLS non renouvelés.
- **Failles des images en service**, lues dans les rapports de [Trivy Operator](https://github.com/aquasecurity/trivy-operator) s'il est installé.
- **Alertes [Falco](https://falco.org)**, reçues de falcosidekick.
- **Erreurs et événements de sécurité de vos applications** (`POST /logs`, `POST /security-events` sur le service de l'agent), nettoyés avant envoi.

## Ce que l'agent peut faire, et ne peut pas faire

- La liaison est **sortante uniquement** : l'agent appelle Ripost en HTTPS avec son jeton. Ripost ne se connecte jamais à votre cluster.
- Son rôle Kubernetes est en **lecture seule**, limité aux objets qu'il lit (`chart/ripost-agent/templates/rbac.yaml`). Il ne lit jamais les Secrets.
- Rien n'est modifié dans votre cluster.
- **Filtrage avant envoi** : pour une erreur, ne sortent ni le corps des requêtes, ni les valeurs saisies, ni les variables locales, ni les paramètres SQL, ni les arguments des tâches, ni la chaîne de requête des URL ; les secrets sont masqués et les chaînes entre guillemets des messages d'exception aussi. Pour une alerte Falco, seuls quelques champs sortent (espace de noms, pod, conteneur, image, processus, adresse et port distants). Ne sortent jamais la ligne de commande, les arguments, les chemins de fichiers ni le message complet de Falco. Pour une faille d'image, seule la règle détectée sort, jamais la valeur d'un secret.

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
