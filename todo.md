# 1.0

- [x] L'expiration de la console admin arrive avant la fin de la période de changement autorisé.
- [x] Le bouton forget dans l'interface de sélection de compte devrait être dans la bulle de sélection de compte à côté de "Signed out"
- [x] Améliorer grandement les logs beaucoup d'event n'y sont pas loggés, et certains logs sont inutiles. Il faut revoir la stratégie de logging.
- [x] Revoir l'interface de filtre de logs, on n'a qu'un seul champ action sans connaitre la liste des actions possibles. Il faudrait soit avoir un champ de type select avec toutes les actions possibles, soit un champ texte avec autocomplétion.
- [x] Dans les logs il y a parfois des mélange entre les actors et les targets, il faudrait clarifier la distinction entre les deux.
- [x] Dans les logs, rajouter un badge à côté de l'action pour savoir si c'est fait par le système ou par un utilisateur.
- [x] Dans les logs retrouvé le target et l'ip dans le détail de l'action./
- [x] Ajouter un bouton pour télécharger les logs (filtrés ou non filtrés) sur une période donnée ou non donnée en CSV ou JSON.
- [x] Pour les Signing Keys, si possible faire correspondre l'id de la clé avec celle enregistrée dans le wallet pour pouvoir retrouver la clé plus facilement.
- [x] Quand une clé est retiré car "expired", il faut également la retirer du wallet, sinon elle reste visible dans le wallet et on peut croire qu'elle est encore valide (joindre cette feature avec le bouton "Retire expired keys" de la console admin et le faire aussi de manière automatique).
- [x] La valeur pour les l'expiration des liens d'invitation, doit être configurable dans la console admin dans Settings > Security > Invitation link expiration. Il faut que cette valeur soit configurable par l'admin et non pas hardcodée dans le code.

# 2.0

- [x] Tous les emails envoyés ont des scores très bas, il faut revoir les templates et les headers pour améliorer la délivrabDans le ilité et éviter que les emails soient considérés comme du spam.
- [x] Ajouter une gestion des langues dans la console admin, pour pouvoir changer la langue de l'interface et des emails envoyés, paramétrable par realm et par utilisateur, définition dans des fichiers json.
- [x] Les boutons dans les mails ne clique que sur le texte et pas sur le bouton, il faut revoir les templates pour que le bouton soit cliquable.
- [x] Ajouté le favicon pour la user console.
- [x] Ajouter de la configuration pour les emails dans la console admin, pour pouvoir changer le nom de l'expéditeur, l'adresse email de l'expéditeur, le reply-to et l'image de l'expéditeur.
- [x] Ajouter la possibilité d'ajouter des users dans un realm via un fichier CSV, pour pouvoir créer des utilisateurs en masse.
- [x] Ajouter la possibilité de faire des actions en masse sur les users, clients, groups et roles, pour pouvoir faire des actions en masse sur les utilisateurs, clients, groupes et rôles. (bulk actions)

# 3.0 — Robustesse et sécurité (bloquant prod)
- [x] [Bug] Aucune purge des données expirées : les sessions, access/refresh tokens, liens de reset/activation utilisés ou expirés, tentatives de connexion et known accounts ne sont jamais supprimés (seuls les rapports d'import CSV et les trusted devices, utilisateur par utilisateur, sont nettoyés). Les tables grossissent indéfiniment. Ajouter un job de nettoyage périodique (sur le modèle de `TimeoutService.RunEnforcer`), sûr en multi-instance.
- [x] [Bug] Les serveurs HTTP (`cmd/idp/main.go`, `cmd/idp-admin/main.go`) n'ont que `ReadHeaderTimeout` : pas de `ReadTimeout`, `WriteTimeout` ni `IdleTimeout`. Un client lent peut garder des connexions ouvertes indéfiniment (slowloris sur le corps de la requête). Attention : le `WriteTimeout` doit rester supérieur à la durée d'un export d'audit (10 min côté console) ou d'une action en masse.
- [x] [Bug] Pas de rate limit sur `/token` (authentification client par secret), `/introspect`, `/revoke` ni sur le login SAML : brute force de `client_secret` et charge illimitée possibles. Ajouter une limite par client_id et par IP.
- [x] [Bug] Arrêt du serveur pendant un déploiement : le graceful shutdown laisse 15 s, alors qu'une action en masse (jusqu'à 500 éléments) tourne avec `context.WithoutCancel`. Un `deploy.sh` pendant un bulk coupe l'opération à moitié sans trace des éléments non traités.
- [x] [Bug] Les actions en masse sont synchrones : la console abandonne au bout de 3 min (`BULK_TIMEOUT_MS`) alors que le serveur continue (500 éléments avec envoi de mails). L'admin voit une erreur alors que l'action a bien été faite. Passer les bulks en tâches asynchrones avec suivi de progression, comme l'import CSV.
- [x] [Bug] « Forcer le changement de mot de passe » (unitaire et en masse) n'est pas atomique : le mail part, puis `MustChangePassword` est posé, puis les sessions sont révoquées. Si une étape échoue, l'utilisateur reçoit un lien mais reste connecté ou n'est pas marqué. Faire flag + révocation dans une transaction et envoyer le mail en dernier.
- [x] [Feature] Rétention configurable des journaux d'audit par realm (Settings > Audit > Rétention : 90 jours, 1 an, illimité) avec purge automatique, pour le RGPD et la taille de la base.

# 3.0 bis — Correctifs d'audit (bloquant prod)
- [x] [Bug] `cmd/idp` n'attend pas la fin de `Shutdown` : les requêtes en cours sont coupées à chaque déploiement. Reprendre le canal `drained` de `cmd/idp-admin` et ajouter `stop_grace_period` au service `idp`. (audit B-01)
- [x] [Bug] La limite de connexion par IP (20 / 15 min) est codée en dur et compte les succès : une entreprise derrière une seule adresse est bloquée. Ne compter que les échecs et la rendre réglable. (audit B-03)
- [x] [Bug] Nom d'utilisateur et e-mail sont sensibles à la casse, et un nom d'utilisateur peut être l'e-mail d'un autre compte. Normaliser, index uniques sur `lower()`, migration avec détection des collisions. (audit B-04)
- [x] [Bug] Révocation de toutes les sessions : arrêt à la première erreur Valkey, `Touch` sans condition de statut, entrées de cache jamais revalidées. Une session révoquée peut rester valide dans la console de compte. (audit B-02)
- [x] [Bug] `ResetPassword` consomme le lien avant d'écrire le mot de passe et de révoquer les sessions, sans transaction. (audit B-06)
- [x] [Bug] `deploy.sh` applique les migrations de `main` quelle que soit la version déployée, sans sauvegarde. Embarquer les migrations dans l'image (`idp migrate`) et vérifier la version du schéma au démarrage. (audit B-07, B-16, F-20)
- [x] [Bug] `/health` ne vérifie rien et les images `idp` / `idp-admin` n'ont pas de sonde. Ajouter `/healthz`, `/readyz` et `idp healthcheck`. (audit B-08)
- [x] [Bug] « Expiration du mot de passe » (90 jours par défaut) est affiché dans la console mais jamais appliqué. Le masquer et passer le défaut à 0 d'ici son implémentation. (audit B-05)
- [x] [Bug] Création et modification d'un compte en plusieurs écritures séparées ; purge du journal d'audit sans trace. Transactions (`InTx`) et entrée d'audit `audit_log.purged`. (audit B-15, B-17, lot B)
- [x] [Bug] Verrouillage de n'importe quel compte par un tiers, administrateurs compris ; cookie de session sans préfixe. `ip_allowlist` appliquée à la connexion, appareils connus épargnés par un verrouillage, cookies `__Host-`. (audit B-14, B-18, lot C)
- [x] [Bug] Valkey sans mot de passe ni TLS, panne de Valkey bloquante, realm relu en base à chaque requête. Connexion réglable (ACL, TLS, sentinel, cluster), mode dégradé en mémoire, cache des realms. (audit B-09, B-11, B-19, lot D)
- [x] [Bug] E-mails perdus après une panne SMTP ou un redémarrage ; `email_verified` jamais renseigné. Boîte d'envoi en base avec reprise sur 24 h et bouton « renvoyer », état vérifié de l'adresse et lien de vérification. (audit B-12, B-13, F-22, F-11 en partie, lot E)
- [x] [Bug] Vault : jeton statique, chemin de montage non réglable, panique possible. AppRole avec renouvellement du jeton, `VAULT_TRANSIT_MOUNT`, `VAULT_NAMESPACE`. (audit B-10, lot F)

---

# Feuille de route à partir de la 3.1

Ce qui restait dans ce fichier et les 42 fonctionnalités de l'audit ([audit/FEATURES.md](audit/FEATURES.md), qui garde le détail de chaque `F-xx`), regroupés en **lots** : des fonctionnalités qui touchent le même code et se livrent ensemble. Les lettres A à F désignent les lots de bugs de [audit/BUGS.md](audit/BUGS.md) ; les lots de fonctionnalités portent un numéro, qui est aussi leur rang.

**Ordre** des versions, des lots, puis des items dans un lot : priorité pour la maturité et la sécurité du projet. Critères, dans l'ordre : ce qui peut laisser une installation irrécupérable ou une panne invisible, puis ce qui affaiblit une promesse de sécurité, puis ce qui bloque un usage, puis le confort. Une fonctionnalité moins prioritaire reste dans un lot quand elle touche le même code (F-07 avec F-06, par exemple).

**Notation.** `P1` (attendu avant une 1.0 publique), `P2` (dans l'année), `P3` (confort ou niche) et `S` (moins d'un jour), `M` (un à trois jours), `L` (plus de trois jours) viennent de l'audit. `~M` est une estimation, pour un item que l'audit n'a pas chiffré.

**Déjà livrées avec les lots de bugs** : F-20 (lot A ; les migrations sont dans une image `migrate` taguée comme `idp`, sans sous-commande `idp migrate`) et F-22 (lot E). F-11 et F-19 le sont en partie : leur reste est dans les lots 6 et 4.

**Tags et versions.** Aucun tag n'existe encore : les numéros 3.1 à 4.1 ci-dessus ne sont que des étiquettes de la feuille de route, pas des versions publiées. Les tags suivent la semver sans changement de version majeure prévu : `v1.0.0` à la fin du lot 7 (prêt pour la production), puis un mineur par groupe de lots (`v1.1.0` lots 8-13, `v1.2.0` lots 14-18, `v1.3.0` lots 19-23, `v1.4.0` lots 24-26, `v1.5.0` lots 27-28). Chaque lot intermédiaire peut être publié en `-rc.N`. Une version majeure (`v2.0.0`) n'est justifiée que par une rupture à documenter dans `CHANGELOG.md`.

| Lot | Version | Thème | Contenu | Effort |
| --- | --- | --- | --- | --- |
| 1 | 3.1 | Sauvegarde, restauration et versions | F-26, F-25 | M + M |
| 2 | 3.1 | Journaux, métriques et diagnostic | F-23, `/metrics` et santé détaillée, F-21 | S + ~M + M |
| 3 | 3.1 | Clés de signature | F-06, F-07 | M + S |
| 4 | 3.1 | Administrateurs et realm `master` | F-19 (reste), bug N+1 du reset MFA en masse | M + ~S |
| 5 | 3.1 | Politique de mot de passe | F-17, HIBP, historique et expiration | S + ~S + ~M |
| 6 | 3.1 | Adresse e-mail et données personnelles | F-11 (reste), e-mails de changements sensibles, F-15 | M + ~S + M |
| 7 | 3.1 | Politique de sécurité publique et fuzzing | F-39, F-41 | S + S |
| 8 | 3.2 | Service à service | F-01, F-05, F-04 | M + M + M |
| 9 | 3.2 | Sessions hors ligne et refresh tokens | F-02, F-03 | M + S |
| 10 | 3.2 | Déconnexion et conformité OpenID | Back / front-channel logout, OpenID Certification, F-08, F-09 | ~M + ~L + M + S |
| 11 | 3.2 | SAML pour l'entreprise | F-10 | L |
| 12 | 3.2 | Durcissement des jetons | PAR, DPoP | ~M + ~M |
| 13 | 3.2 | Nouveaux grants | Device Authorization Grant, Token Exchange | ~M + ~M |
| 14 | 3.3 | Alertes, webhooks et SIEM | F-34, webhooks signés, F-38 | M + ~M + M |
| 15 | 3.3 | Actions requises à la connexion | F-13 | L |
| 16 | 3.3 | Fournisseurs d'identité externes | Entra ID, Google, GitHub, OIDC / SAML générique | ~L |
| 17 | 3.3 | Captcha et inscription libre | Captcha adaptatif, F-12 | ~M + L |
| 18 | 3.3 | Annuaires : schéma des attributs, SCIM, LDAP | F-14, SCIM 2.0, LDAP / Active Directory | L + ~L + ~L |
| 19 | 3.4 | API d'administration | F-29, tokens d'API scopés, SDK TypeScript et Go | M + ~M + ~M |
| 20 | 3.4 | Prise en main | F-31, F-32, F-30 | M + M + L |
| 21 | 3.4 | Configuration par fichier et export | Configuration YAML / JSON, F-33 | ~L + S |
| 22 | 3.4 | Délégation, impersonation et historique | Délégation fine, impersonation, historique des modifications | ~L + ~M + ~M |
| 23 | 3.4 | Marque et thèmes | F-36, thèmes par realm | S + ~L |
| 24 | 4.0 | Haute disponibilité et charge | Validation multi-instance, F-40 | ~M + M |
| 25 | 4.0 | Organisations (B2B) | Organisations dans un realm | ~L |
| 26 | 4.0 | Déploiement : Kubernetes, traces, mode sans Valkey | F-28, F-24, F-27 | M + M + L |
| 27 | 4.1 | Connexion et sessions | F-18, F-16, F-37 | S + M + M |
| 28 | 4.1 | Console et accessibilité | Recherche globale, F-35, F-42 | ~S + M + M |

# 3.1 — Prêt pour la production : exploitation et sécurité des comptes

## Lot 1 — Sauvegarde, restauration et versions
Seul lot où un manque laisse une installation irrécupérable : une base ou des clés perdues sans restauration jamais testée, une version qu'on ne peut ni épingler ni rétablir. À régler avant d'avoir des utilisateurs réels.
- [x] [Feature] Sauvegarde et restauration outillées : `scripts/backup.sh` et `scripts/restore.sh`, test de restauration en CI, et une page qui dit exactement ce qui est perdu si la base, Valkey ou le KMS disparaît. La sauvegarde avant migration existe déjà dans `deploy.sh` (lot A). (audit F-26, P1, M)
- [x] [Feature] Processus de version : versions sémantiques et tags, `CHANGELOG.md` avec les étapes manuelles de mise à jour, images signées (cosign) avec SBOM, retrait de `latest` des exemples. (audit F-25, P1, M)
- [x] [Tag] Tag possible : `v1.0.0-rc.1` (pré-version). Déplacer `Unreleased` sous `## [1.0.0-rc.1]` dans `CHANGELOG.md`, puis `git tag v1.0.0-rc.1 <sha de main>`.

## Lot 2 — Journaux, métriques et diagnostic
Une panne ou une attaque qu'on ne voit pas ne se corrige pas : le serveur public n'a pas de journal d'accès, aucune métrique n'est exposée, et une variable d'environnement fausse ne se révèle qu'au premier usage.
- [x] [Feature] Journaux structurés et journal d'accès : `LOG_FORMAT=json`, `LOG_LEVEL`, une ligne par requête (méthode, chemin sans secrets, statut, durée, realm, identifiant de requête), identifiant de requête dans chaque ligne `slog` et dans les entrées d'audit, `log.Printf` restants remplacés. (audit F-23, P1, S)
- [x] [Feature] Endpoint `/metrics` Prometheus (connexions, échecs, latence, tokens émis) et healthcheck détaillé. `/readyz` couvre déjà la base et Valkey (lots A et D) : restent le KMS et le SMTP. (~M)
- [x] [Feature] Commande de diagnostic `idp doctor`, qui vérifie tout d'un coup : base et version du schéma, Valkey, KMS (signature réelle), SMTP (connexion, authentification, SPF / DKIM du domaine d'envoi), cohérence de `PUBLIC_URL` et du certificat TLS, `TRUSTED_PROXIES`, dérive d'horloge, base GeoIP. (audit F-21, P1, M)
- [x] [Tag] Tag possible : `v1.0.0-rc.2` (pré-version). Déplacer `Unreleased` sous `## [1.0.0-rc.2]` dans `CHANGELOG.md`, puis `git tag v1.0.0-rc.2 <sha de main>`.

## Lot 3 — Clés de signature
Une instance laissée seule signe avec la même clé pendant des années : la rotation existe mais rien ne la déclenche.
- [x] [Feature] Rotation automatique des clés de signature : `key_rotation_interval_days` par realm (90 par défaut), exécutée par la tâche périodique existante (`RunRetirer`), sûre en multi-instance. Un échec est journalisé en erreur, puis alerté par e-mail quand le lot 14 existe. (audit F-06, P1, M)
- [x] [Feature] Taille des clés RSA réglable (3072, 4096) au moment de la rotation ; le backend Vault ne crée que du `rsa-2048`. (audit F-07, P3, S)
- [x] [Tag] Tag possible : `v1.0.0-rc.3` (pré-version). Déplacer `Unreleased` sous `## [1.0.0-rc.3]` dans `CHANGELOG.md`, puis `git tag v1.0.0-rc.3 <sha de main>`.

## Lot 4 — Administrateurs et realm `master`
Le realm d'administration est servi par le serveur public : un compte administrateur compromis donne tout. `ip_allowlist` et les appareils connus sont faits (lot C), reste le second facteur.
- [x] [Feature] Second facteur résistant à l'hameçonnage obligatoire pour les administrateurs (passkey ou clé de sécurité, pas TOTP seul), et alerte e-mail à chaque connexion d'administrateur depuis un nouvel appareil, activée par défaut. (audit F-19, P1, M)
- [x] [Bug] Le reset MFA en masse fait une requête `UsersWithActiveMFA` par utilisateur (N+1, confirmé : `internal/core/service/admin_bulk.go:557` l'appelle avec un seul id). Charger tous les utilisateurs du lot en une fois. (~S)
- [x] [Tag] Tag possible : `v1.0.0-rc.4` (pré-version). Déplacer `Unreleased` sous `## [1.0.0-rc.4]` dans `CHANGELOG.md`, puis `git tag v1.0.0-rc.4 <sha de main>`.

## Lot 5 — Politique de mot de passe
La politique ne contrôle que la longueur et l'égalité avec l'identifiant. Les trois items passent par `password_policy.go`.
- [x] [Feature] Liste locale de mots de passe interdits : les 100 000 plus courants, embarqués (environ 1 Mo, sans dépendance). Couvre les installations isolées et sert de repli quand HIBP ne répond pas. (audit F-17, P1, S)
- [x] [Feature] Vérification des mots de passe compromis (Have I Been Pwned en k-anonymity, activable par realm) au reset, au changement de mot de passe et à l'inscription (lot 17). (~S)
- [x] [Feature] Politique de mot de passe étendue : historique (interdire les N derniers mots de passe) et expiration optionnelle par realm. Le réglage `password_expiry_days` est masqué et forcé à 0 depuis B-05 : le réafficher une fois appliqué. (~M)
- [x] [Tag] Tag possible : `v1.0.0-rc.5` (pré-version). Déplacer `Unreleased` sous `## [1.0.0-rc.5]` dans `CHANGELOG.md`, puis `git tag v1.0.0-rc.5 <sha de main>`.

## Lot 6 — Adresse e-mail et données personnelles
Le RGPD est cité dans les objectifs du projet, et un utilisateur ne peut aujourd'hui ni changer son adresse, ni télécharger ses données, ni supprimer son compte.
- [x] [Feature] Changement d'adresse e-mail par l'utilisateur depuis la console de compte, avec confirmation sur la nouvelle adresse et avertissement sur l'ancienne. La vérification d'adresse (`email_verified_at`, lien de vérification) est faite (lot E). Risque : un client qui rattache ses comptes par l'e-mail (NameID SAML `emailAddress`, ou claim `email` au lieu de `sub` en OIDC) crée un nouveau compte ou perd l'utilisateur. Décisions : (audit F-11, P1, M)
  - Réglage par realm `email_change_allowed`, désactivé par défaut. L'administrateur peut toujours modifier l'adresse (rectification RGPD, article 16).
  - L'adresse n'est remplacée qu'après confirmation : la nouvelle va dans `pending_email` et n'est appliquée qu'au clic sur le lien ; `email_verified` ne passe jamais à vrai sur une adresse non prouvée (sinon un client qui rattache par e-mail peut ouvrir le compte d'un tiers).
  - Avertissement dans la console d'administration sur ce réglage et sur le choix du NameID `emailAddress` (préférer `persistent`) ; même mention dans `docs/` : un client identifie ses comptes par `sub` ou par un NameID persistent, jamais par l'e-mail.
  - Notification à l'ancienne adresse (item suivant) et entrée d'audit `user.email_changed`.
  - Écarté : bloquer le changement quand l'utilisateur a déjà utilisé un client SAML en NameID e-mail (il faudrait croiser consentements et historique, alors qu'un réglage et un avertissement couvrent déjà le cas).
- [x] [Feature] Prévenir l'utilisateur par mail des changements sensibles faits sur son compte : MFA réinitialisée par un admin, mot de passe changé, adresse e-mail modifiée, nouvelle passkey ajoutée. Des notifications existent déjà (`password_changed`, `mfa_reset`, `mfa_method_added`) : vérifier qu'elles couvrent chaque cas, puis ajouter l'adresse modifiée, y compris par un administrateur. (~S)
- [x] [Feature] Export et suppression de ses données par l'utilisateur (RGPD, articles 15, 17 et 20) : export JSON (profil, sessions, consentements, historique), demande de suppression avec délai de rétractation, anonymisation des entrées d'audit du compte supprimé. (audit F-15, P1, M)
- [x] [Tag] Tag possible : `v1.0.0-rc.6` (pré-version). Déplacer `Unreleased` sous `## [1.0.0-rc.6]` dans `CHANGELOG.md`, puis `git tag v1.0.0-rc.6 <sha de main>`.

## Lot 7 — Politique de sécurité publique et fuzzing
Peu coûteux et attendu avant toute adoption d'un fournisseur d'identité. Sans dépendance : peut se faire en parallèle des lots 1 à 6.
- [x] [Feature] `SECURITY.md` (comment signaler une faille), `/.well-known/security.txt`, `CONTRIBUTING.md` et un modèle de menaces court : ce qui est protégé, contre qui, et ce qui ne l'est pas. (audit F-39, P1, S)
- [x] [Feature] Fuzzing des deux analyseurs exposés à des données non fiables : cibles `go test -fuzz` sur `parseXML`, `verifyInbound` (SAML) et l'import CSV, lancées périodiquement en CI. (audit F-41, P2, S)
- [x] [Tag] Tag possible : `v1.0.0` (version finale). Avant : activer � Private vulnerability reporting � (Settings > Security du d�p�t), sinon le lien de `SECURITY.md` ne m�ne nulle part. Déplacer `Unreleased` sous `## [1.0.0]` dans `CHANGELOG.md`, puis `git tag v1.0.0 <sha de main>`.

# 3.2 — Standards OIDC / OAuth / SAML

## Lot 8 — Service à service
`client_credentials` est le grant le plus demandé après le code d'autorisation, et il n'existe pas. Les tokens d'API admin (lot 19), DPoP (lot 12) et Token Exchange (lot 13) en dépendent.
- [x] [Feature] Grant `client_credentials` et comptes de service : un compte de service par client confidentiel, avec ses rôles et ses scopes ; pas de session SSO derrière le jeton (le code suppose une session partout : `tokenContext`, `capToSession`) ; limite de débit par client ; entrée d'audit `token.issued`. (audit F-01, P1, M)
- [x] [Feature] Console admin des comptes de service (PR séparé) : cases des grants dans le tiroir client, rôles du compte de service (ajout et retrait, API admin comprise), libellé de l'acteur d'audit `client`. Aujourd'hui seule la CLI les définit, à la création (`--grant client_credentials --service-role`). (S)
- [x] [Feature] Authentification client par clé (`private_key_jwt`) : JWKS ou `jwks_uri` par client, pour ne plus partager de secret. Base de DPoP et des profils FAPI. (audit F-05, P2, M)
- [x] [Feature] Audiences d'API (RFC 8707) : « ressources » déclarées par realm (identifiant, scopes), paramètre `resource` et claim `aud` correspondant, pour qu'une API vérifie qu'un jeton lui est destiné. (audit F-04, P2, M)
- [x] [Tag] Tag possible : `v1.1.0-rc.1` (pré-version). Déplacer `Unreleased` sous `## [1.1.0-rc.1]` dans `CHANGELOG.md`, puis `git tag v1.1.0-rc.1 <sha de main>`.

## Lot 9 — Sessions hors ligne et refresh tokens
Un refresh token obtenu avec `offline_access` meurt avec la session SSO (8 h par défaut) : une application mobile reconnecte son utilisateur chaque jour.
- [x] [Feature] Vraies sessions hors ligne (`offline_access`) : session distincte de celle du navigateur, avec sa propre durée (30 jours d'inactivité, 1 an au plus), visible et révocable dans la console de compte et la console d'administration. (audit F-02, P1, M)
- [x] [Feature] Tolérance de réutilisation du refresh token : fenêtre de quelques secondes pendant laquelle l'ancien jeton donne de nouveaux jetons de la même famille, au lieu de révoquer la famille. Réglage par client (`refresh_token_reuse_interval`, 0 à 10 s), 0 par défaut. (audit F-03, P2, S)
- [x] [Tag] Tag possible : `v1.1.0-rc.2` (pré-version). Déplacer `Unreleased` sous `## [1.1.0-rc.2]` dans `CHANGELOG.md`, puis `git tag v1.1.0-rc.2 <sha de main>`.

## Lot 10 — Déconnexion et conformité OpenID
Une session révoquée (admin, timeout, reset de mot de passe) doit déconnecter les applications ; la suite de conformité prouve le reste et exerce `acr_values`, `claims` et CORS.
- [x] [Feature] Back-channel et front-channel logout OIDC : déconnecter les applications quand la session SSO est révoquée (admin, timeout, reset de mot de passe). (~M)
- [x] [Feature] Passer la suite de conformité OpenID (OpenID Certification) et corriger les écarts trouvés. (~L)
- [x] [Feature] `acr` / `acr_values` et paramètre `claims` : une application peut demander un niveau d'authentification (exiger un second facteur sur une seule application sensible, sans politique de realm) ou des claims précis. (audit F-08, P3, M)
- [x] [Feature] Origines CORS par client (les « Web Origins » de Keycloak), à la place de la politique actuelle qui accepte toute origine sans cookies. (audit F-09, P3, S)
- [x] [Tag] Tag possible : `v1.1.0-rc.3` (pré-version). Déplacer `Unreleased` sous `## [1.1.0-rc.3]` dans `CHANGELOG.md`, puis `git tag v1.1.0-rc.3 <sha de main>`.

## Lot 11 — SAML pour l'entreprise
Plusieurs fournisseurs de services d'entreprise exigent ce qui manque. (audit F-10, P2, L)
- [x] [Feature] Chiffrement de l'assertion avec le certificat du fournisseur de services.
- [x] [Feature] Plusieurs URL ACS et `AssertionConsumerServiceIndex`.
- [x] [Feature] Connexion initiée par l'IdP, pour un portail d'applications.
- [x] [Feature] Rafraîchissement périodique des métadonnées du fournisseur par URL, avec alerte avant l'expiration de son certificat (e-mail avec le lot 14).
- [ ] [Tag] Tag possible : `v1.1.0-rc.4` (pré-version). Déplacer `Unreleased` sous `## [1.1.0-rc.4]` dans `CHANGELOG.md`, puis `git tag v1.1.0-rc.4 <sha de main>`.

## Lot 12 — Durcissement des jetons
Limite le vol et le rejeu de jetons. DPoP s'appuie sur les clés de client du lot 8.
- [ ] [Feature] Pushed Authorization Requests (RFC 9126), avec une option « PAR obligatoire » par client. (~M)
- [ ] [Feature] DPoP (RFC 9449) : tokens liés à une clé du client pour limiter le vol de tokens. (~M)
- [ ] [Tag] Tag possible : `v1.1.0-rc.5` (pré-version). Déplacer `Unreleased` sous `## [1.1.0-rc.5]` dans `CHANGELOG.md`, puis `git tag v1.1.0-rc.5 <sha de main>`.

## Lot 13 — Nouveaux grants
Ouvre des usages sans renforcer l'existant : dernier de la 3.2. Token Exchange s'appuie sur le lot 8.
- [ ] [Feature] Device Authorization Grant (RFC 8628) pour les CLI, TV et objets connectés. (~M)
- [ ] [Feature] Token Exchange (RFC 8693) pour les appels service à service au nom d'un utilisateur. (~M)
- [ ] [Tag] Tag possible : `v1.1.0` (version finale). Déplacer `Unreleased` sous `## [1.1.0]` dans `CHANGELOG.md`, puis `git tag v1.1.0 <sha de main>`.

# 3.3 — Intégrations et cycle de vie des comptes

## Lot 14 — Alertes, webhooks et SIEM
Rien ne prévient un administrateur de ce qui va casser, et le journal d'audit est modifiable par quiconque accède à la base. Les trois items partagent la diffusion des événements vers l'extérieur.
- [ ] [Feature] Alertes aux administrateurs, par e-mail puis par webhook : certificat d'un fournisseur SAML qui expire, rotation de clé en échec ou en retard, envois SMTP en échec répété, compte administrateur verrouillé, purge en erreur, KMS injoignable. (audit F-34, P2, M)
- [ ] [Feature] Webhooks signés (HMAC) sur les événements d'audit (utilisateur créé, connexion échouée, compte verrouillé…), avec retries et journal des livraisons dans la console admin. La boîte d'envoi des e-mails (lot E) donne le modèle de reprise. (~M)
- [ ] [Feature] Intégrité du journal d'audit et envoi vers un SIEM : chaînage des entrées par empreinte pour détecter une suppression ou une modification, et envoi en continu vers un collecteur externe (syslog ou OTLP). (audit F-38, P2, M)
- [ ] [Tag] Tag possible : `v1.2.0-rc.1` (pré-version). Déplacer `Unreleased` sous `## [1.2.0-rc.1]` dans `CHANGELOG.md`, puis `git tag v1.2.0-rc.1 <sha de main>`.

## Lot 15 — Actions requises à la connexion
Le changement de mot de passe forcé et l'enrôlement MFA sont deux cas codés à part. Prérequis de l'inscription libre (lot 17), du profil à compléter après un provisioning JIT (lot 16) et des conditions d'utilisation (lot 27).
- [ ] [Feature] Mécanisme général d'« actions requises », comme celui de Keycloak : reprendre le changement de mot de passe forcé et l'enrôlement MFA, puis ajouter « vérifier son adresse » et « compléter son profil ». Chaque nouvelle règle devient une action, plus un cas particulier dans le flux de connexion. (audit F-13, P2, L)
- [ ] [Tag] Tag possible : `v1.2.0-rc.2` (pré-version). Déplacer `Unreleased` sous `## [1.2.0-rc.2]` dans `CHANGELOG.md`, puis `git tag v1.2.0-rc.2 <sha de main>`.

## Lot 16 — Fournisseurs d'identité externes
La demande d'intégration la plus fréquente : se connecter avec le compte de l'entreprise.
- [ ] [Feature] Fournisseurs d'identité externes (Microsoft Entra ID / Azure AD, Google, GitHub, OIDC ou SAML générique) : connexion via ces IDP, liaison au compte existant et création automatique des utilisateurs à leur première connexion (provisioning JIT), pour peupler un realm en masse sans import CSV. (~L)
- [ ] [Tag] Tag possible : `v1.2.0-rc.3` (pré-version). Déplacer `Unreleased` sous `## [1.2.0-rc.3]` dans `CHANGELOG.md`, puis `git tag v1.2.0-rc.3 <sha de main>`.

## Lot 17 — Captcha et inscription libre
Le captcha vient en premier : il protège déjà la connexion et le mot de passe oublié, et l'inscription ne s'ouvre pas sans lui. Dépend des lots 5 (HIBP), 6 (adresse e-mail) et 15 (vérification de l'adresse à la connexion).
- [ ] [Feature] Captcha adaptatif après N échecs (Turnstile, hCaptcha ou proof-of-work auto-hébergé) sur le login, le mot de passe oublié et l'inscription. (~M)
- [ ] [Feature] Inscription libre, activable par realm : vérification de l'adresse obligatoire, liste de domaines autorisés, rôle et groupe par défaut, limite de débit et captcha. (audit F-12, P2, L)
- [ ] [Tag] Tag possible : `v1.2.0-rc.4` (pré-version). Déplacer `Unreleased` sous `## [1.2.0-rc.4]` dans `CHANGELOG.md`, puis `git tag v1.2.0-rc.4 <sha de main>`.

## Lot 18 — Annuaires : schéma des attributs, SCIM, LDAP
SCIM et LDAP doivent faire correspondre des attributs : le schéma vient d'abord.
- [ ] [Feature] Schéma des attributs utilisateur, par realm : liste des attributs, type, validation, qui peut les lire et les modifier (utilisateur, administrateur), lesquels sont obligatoires. Remplace le JSON libre de `profile`. (audit F-14, P2, L)
- [ ] [Feature] Serveur SCIM 2.0 pour le provisioning automatique des utilisateurs et groupes depuis un annuaire. (~L)
- [ ] [Feature] Fédération LDAP / Active Directory (authentification et synchronisation des utilisateurs). (~L)
- [ ] [Tag] Tag possible : `v1.2.0` (version finale). Déplacer `Unreleased` sous `## [1.2.0]` dans `CHANGELOG.md`, puis `git tag v1.2.0 <sha de main>`.

# 3.4 — Console admin, automatisation et personnalisation

## Lot 19 — API d'administration
Un contrat d'API stable et des droits limités pour l'automatisation, au lieu d'une session d'administrateur complète. La spécification vient avant les tokens, les SDK en sont générés. Les tokens s'appuient sur `client_credentials` (lot 8).
- [ ] [Feature] Spécification OpenAPI de l'Admin API, avec une règle de compatibilité pour `/api/v1`. (audit F-29, P1, M)
- [ ] [Feature] Tokens d'API admin scopés (par realm et par droits) pour automatiser la configuration depuis une CI ou des scripts. (~M)
- [ ] [Feature] SDK TypeScript et Go pour l'API admin et pour intégrer le SSO dans une application, générés depuis la spécification OpenAPI (s'appuie sur les tokens d'API admin). (~M)
- [ ] [Tag] Tag possible : `v1.3.0-rc.1` (pré-version). Déplacer `Unreleased` sous `## [1.3.0-rc.1]` dans `CHANGELOG.md`, puis `git tag v1.3.0-rc.1 <sha de main>`.

## Lot 20 — Prise en main
Réduit le temps entre `git clone` et une première application connectée : le gain de facilité le plus visible pour un nouvel utilisateur.
- [ ] [Feature] Modèles de client (application web, SPA, mobile, service à service, SAML générique), préréglages pour les applications courantes (GitLab, Grafana, Nextcloud, AWS), extrait de configuration à copier côté application, et bouton « tester la connexion » qui déroule une connexion et montre le résultat. (audit F-31, P1, M)
- [ ] [Feature] Aperçu des jetons d'un utilisateur pour un client (l'« Evaluate » de Keycloak) : ID token, jeton d'accès et assertion SAML calculés sans connexion réelle. (audit F-32, P2, M)
- [ ] [Feature] Assistant web de première installation, à usage unique et protégé par un jeton affiché dans les journaux, à la place de `idp-admin bootstrap` et du secret à recopier dans `.env`. (audit F-30, P2, L)
- [ ] [Tag] Tag possible : `v1.3.0-rc.2` (pré-version). Déplacer `Unreleased` sous `## [1.3.0-rc.2]` dans `CHANGELOG.md`, puis `git tag v1.3.0-rc.2 <sha de main>`.

## Lot 21 — Configuration par fichier et export
- [ ] [Feature] Configuration par fichier (YAML/JSON) des realms, clients, client scopes, groupes, rôles et utilisateurs, appliquée au démarrage. Les objets concernés sont affichés « Managed by configuration » et en lecture seule dans la console. Le même format sert à l'export / import complet d'un realm (sauvegarde, migration, duplication d'environnements). (~L)
- [ ] [Feature] Export des utilisateurs (l'import CSV existe, pas l'export) et suppression d'un realm (aucune route aujourd'hui). (audit F-33, P2, S)
- [ ] [Tag] Tag possible : `v1.3.0-rc.3` (pré-version). Déplacer `Unreleased` sous `## [1.3.0-rc.3]` dans `CHANGELOG.md`, puis `git tag v1.3.0-rc.3 <sha de main>`.

## Lot 22 — Délégation, impersonation et historique
Trois façons de limiter et de tracer ce que fait un administrateur ; elles touchent le contrôle d'accès de l'Admin API et le journal d'audit.
- [ ] [Feature] Délégation d'administration fine : un admin de realm limité à un groupe d'utilisateurs ou à certains clients. (~L)
- [ ] [Feature] Impersonation (« se connecter en tant que ») réservée aux super-admins, avec motif obligatoire, audit et bannière visible pendant la session. (~M)
- [ ] [Feature] Historique des modifications d'un objet (diff avant/après) consultable depuis sa page, à partir du journal d'audit. (~M)
- [ ] [Tag] Tag possible : `v1.3.0-rc.4` (pré-version). Déplacer `Unreleased` sous `## [1.3.0-rc.4]` dans `CHANGELOG.md`, puis `git tag v1.3.0-rc.4 <sha de main>`.

## Lot 23 — Marque et thèmes
La marque par realm couvre la majorité des demandes pour un coût faible : elle passe avant les thèmes complets.
- [ ] [Feature] Marque par realm sans thème complet : logo, couleur d'accent et nom affiché (le réglage `mail_logo_url` existe déjà pour les e-mails). (audit F-36, P2, S)
- [ ] [Feature] Thèmes personnalisables par realm pour les écrans de connexion, d'inscription, de MFA et de reset de mot de passe (templates HTML/CSS/JS, à la manière des thèmes Keycloak), avec aperçu dans la console. (~L)
- [ ] [Tag] Tag possible : `v1.3.0` (version finale). Déplacer `Unreleased` sous `## [1.3.0]` dans `CHANGELOG.md`, puis `git tag v1.3.0 <sha de main>`.

# 4.0 — Multi-tenant et haute disponibilité

## Lot 24 — Haute disponibilité et charge
- [ ] [Feature] Haute disponibilité : valider et documenter le fonctionnement multi-instance (lockout, rate limit Valkey, enforcer des timeouts, rotation des clés, boîte d'envoi des e-mails, mode dégradé sans Valkey) derrière un load balancer. (~M)
- [ ] [Feature] Tests de charge et guide de dimensionnement : scénario k6 (connexion, échange de code, refresh, userinfo), résultats sur une machine de référence, tableau « N utilisateurs → telle machine ». Le débit est borné par `PASSWORD_HASH_CONCURRENCY` et par un appel au KMS par signature. (audit F-40, P2, M)
- [ ] [Tag] Tag possible : `v1.4.0-rc.1` (pré-version). Déplacer `Unreleased` sous `## [1.4.0-rc.1]` dans `CHANGELOG.md`, puis `git tag v1.4.0-rc.1 <sha de main>`.

## Lot 25 — Organisations (B2B)
- [ ] [Feature] Organisations (B2B) dans un realm : membres, invitations, rôles par organisation et claim `org` dans les tokens. (~L)
- [ ] [Tag] Tag possible : `v1.4.0-rc.2` (pré-version). Déplacer `Unreleased` sous `## [1.4.0-rc.2]` dans `CHANGELOG.md`, puis `git tag v1.4.0-rc.2 <sha de main>`.

## Lot 26 — Déploiement : Kubernetes, traces, mode sans Valkey
- [ ] [Feature] Chart Helm et manifestes Kubernetes, à partir des sondes et de l'image `migrate` du lot A. (audit F-28, P3, M)
- [ ] [Feature] Traces OpenTelemetry, en complément des métriques du lot 2, activées seulement si `OTEL_EXPORTER_OTLP_ENDPOINT` est défini. (audit F-24, P3, M)
- [ ] [Feature] (à trancher) Mode sans Valkey pour les petites installations : état en mémoire ou sur PostgreSQL pour une seule instance, qui refuse de démarrer avec plusieurs. À peser contre le lot 24 ; le repli en mémoire du mode dégradé (lot D, `internal/cache/fallback`) peut servir de base. (audit F-27, P3, L)
- [ ] [Tag] Tag possible : `v1.4.0` (version finale). Déplacer `Unreleased` sous `## [1.4.0]` dans `CHANGELOG.md`, puis `git tag v1.4.0 <sha de main>`.

# 4.1 — Confort et cas d'usage de niche

## Lot 27 — Connexion et sessions
- [ ] [Feature] Nombre maximal de sessions par utilisateur, réglable par realm, avec fermeture de la session la plus ancienne. (audit F-18, P3, S)
- [ ] [Feature] Lien magique ou code par e-mail : connexion sans mot de passe pour les utilisateurs sans passkey, et secours quand le second facteur est perdu. À limiter par realm, c'est moins sûr qu'une passkey. (audit F-16, P3, M)
- [ ] [Feature] Conditions d'utilisation versionnées : liens vers les conditions et la politique de confidentialité sur les pages de connexion, acceptation enregistrée avec sa version, nouvelle acceptation exigée quand le texte change. S'appuie sur les actions requises (lot 15). (audit F-37, P3, M)
- [ ] [Tag] Tag possible : `v1.5.0-rc.1` (pré-version). Déplacer `Unreleased` sous `## [1.5.0-rc.1]` dans `CHANGELOG.md`, puis `git tag v1.5.0-rc.1 <sha de main>`.

## Lot 28 — Console et accessibilité
- [ ] [Feature] Recherche globale (Ctrl+K) sur les utilisateurs, clients, rôles et groupes. (~S)
- [ ] [Feature] Graphiques du tableau de bord : connexions et échecs dans le temps, utilisateurs actifs, applications les plus utilisées, à partir des tables existantes. (audit F-35, P3, M)
- [ ] [Feature] Langues et accessibilité : allemand et espagnol en plus de l'anglais et du français, pages de connexion vérifiées au clavier et au lecteur d'écran (WCAG 2.2 AA), sens d'écriture de droite à gauche. (audit F-42, P3, M)
- [ ] [Tag] Tag possible : `v1.5.0` (version finale). Déplacer `Unreleased` sous `## [1.5.0]` dans `CHANGELOG.md`, puis `git tag v1.5.0 <sha de main>`.
