# EXPLAIN.md — comprendre le scanner pour pouvoir l'expliquer

Ce document fait le tour de `web_vuln_scanner.py` : comment ça marche, pourquoi c'est
fait comme ça, et les questions qu'on peut me poser dessus en entretien ou en soutenance.

## 1. Vue d'ensemble

Le script suit quatre étapes :

```
URL -> garde-fou de périmètre -> requêtes GET -> vérifications -> rapport (console + JSON)
```

- **Une seule dépendance réseau : `requests`.** Pas de framework lourd, tout est lisible d'un coup.
- **Tout est fonction** : chaque vérification prend une réponse (ou une session) et renvoie
  une liste de `Constat`. C'est ce qui rend les tests simples.
- **Un constat = 5 champs** : vérification, sévérité, cible, détail observé, piste de correction.
  Un audit qui ne dit pas comment corriger ne sert à rien.

## 2. Le garde-fou de périmètre (`hote_autorise`)

C'est la fonction la plus importante du fichier. Avant toute requête, on extrait le nom
d'hôte de l'URL et on le classe :

- `localhost`, `*.test`, `*.local`, `*.invalid`, `*.example` -> autorisé ;
- adresse IP -> `ipaddress` dit si elle est loopback / privée / link-local -> autorisé ;
- tout le reste -> refusé, sauf si l'utilisateur a passé `--allow-public`.

Pourquoi c'est important : un outil d'audit qui accepte n'importe quelle cible sans
avertissement est un mauvais outil. Ici, la décision de scanner une cible publique est
**explicite et visible dans la commande**.

## 3. Les cinq vérifications

### 3.1 En-têtes de sécurité (`verifier_entetes`)

Simple lookup dans `response.headers` (dictionnaire **insensible à la casse** chez requests).
Deux subtilités :

- `X-Frame-Options` n'est pas signalé si la CSP contient déjà `frame-ancestors`
  (l'équivalent moderne — sinon on crierait au loup sur un site bien configuré) ;
- HSTS n'a de sens qu'en HTTPS : en HTTP local, on le note en « info », pas en défaut.

### 3.2 Cookies (`verifier_cookies`)

Piège classique : `requests` fusionne les en-têtes `Set-Cookie`. On lit donc les en-têtes
**bruts** via `response.raw.headers.getlist("Set-Cookie")` pour traiter chaque cookie
séparément, puis on cherche `httponly`, `secure`, `samesite` en minuscules dans la chaîne.

### 3.3 Divulgation (`verifier_divulgation`)

`Server`, `X-Powered-By`, etc. Sévérité « info » : ce n'est pas une vulnérabilité en soi,
mais ça facilite la reconnaissance d'un attaquant (version précise -> CVE associées).

### 3.4 Réflexion (`verifier_reflexion`)

On génère un **canari** : `wvs` + 8 caractères hex aléatoires (`secrets.token_hex`).
On le met comme valeur de chaque paramètre de la query string, une requête par paramètre.
Si le canari revient dans le HTML, l'entrée n'est pas encodée.

Pourquoi un canari aléatoire plutôt qu'une chaîne fixe ? Pour éviter les faux positifs :
une page peut contenir le mot « test » sans le devoir à notre injection, mais elle ne
contiendra jamais `wvs9f2ab41c` par hasard. La chaîne est volontairement **inoffensive**
(pas de `<script>`) : on mesure l'encodage, on n'exploite rien.

### 3.5 Erreurs SQL (`verifier_erreurs_sql`)

On remplace la valeur de chaque paramètre par `1'` et on cherche dans la réponse des
signatures d'erreurs connues (MySQL, PostgreSQL, Oracle, SQLite, ODBC...). Une apostrophe
qui fait afficher « You have an error in your SQL syntax » signifie que l'entrée arrive
dans la requête SQL **et** que l'erreur n'est pas masquée : c'est l'indice classique
d'une injection SQL basée sur l'erreur.

## 4. Limites et faux positifs (à savoir dire)

- **Indice ≠ preuve.** Une réflexion dans un contexte correctement encodé, ou du texte
  qui ressemble à une erreur SQL, peut tromper le scanner. La confirmation reste manuelle.
- **GET uniquement, query string uniquement.** Les formulaires POST, les en-têtes,
  les JSON ne sont pas testés. C'est un choix : rester peu intrusif.
- **Pas de comparaison de réponses.** Un vrai test d'injection à l'aveugle compare les
  réponses ; ici on ne fait que chercher des messages d'erreur.
- **L'état de session n'est pas géré** : pour une page derrière un login (DVWA...), on
  audite la page de login. Extension prévue : accepter un cookie de session.

## 5. Comment je l'étendrais

1. Crawl léger (récupérer les liens et formulaires de la page d'accueil).
2. Support d'un cookie/en-tête d'authentification pour auditer les pages internes.
3. Détection de l'encodage de contexte (le canari est-il dans du HTML, un attribut, du JS ?).
4. Sortie SARIF pour intégration CI.

## 6. Questions probables en entretien

**Pourquoi écrire ton propre scanner au lieu d'utiliser Nikto ou nuclei ?**
Pour comprendre ce que ces outils font réellement, et pouvoir expliquer chaque vérification.
En pratique réelle j'utiliserais les outils éprouvés ; ce projet est pédagogique.

**Quelle est la différence entre ton test XSS et un vrai exploit XSS ?**
Je détecte l'absence d'encodage avec une chaîne inoffensive. Un exploit injecterait du
JavaScript exécutable. La détection suffit pour signaler et corriger.

**Comment évites-tu les faux positifs ?**
Canari aléatoire unique, signatures d'erreurs précises, et je le dis clairement :
le scanner donne des indices, la confirmation est manuelle.

**Pourquoi un garde-fou de périmètre ?**
Parce qu'un outil de sécurité doit lui-même être responsable. La règle par défaut est
« local uniquement » ; sortir de ce cadre demande une option explicite.

**Comment testes-tu un scanner sans cible vulnérable ?**
Les tests embarquent un mini serveur HTTP (`http.server`) volontairement mal configuré :
endpoints avec et sans en-têtes, avec réflexion, avec fausse erreur SQL. 12 tests,
aucune cible externe, reproductible partout.

**Que faudrait-il pour l'utiliser en entreprise ?**
Gestion de session, crawl, parallélisation, vraie base de signatures, et surtout
validation humaine des résultats. À ce stade, autant utiliser les outils établis :
ce projet sert à apprendre et à montrer que je comprends les fondamentaux.
