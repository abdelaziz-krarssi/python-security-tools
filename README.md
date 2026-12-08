# Python security tools

Petits outils Python **défensifs**, écrits pour auditer mes propres environnements et mes labs d'entraînement.

> ⚠️ **Usage autorisé uniquement.** Ces outils ne doivent tourner que sur des systèmes
> que je possède ou pour lesquels j'ai une autorisation écrite (DVWA, OWASP Juice Shop,
> labs, plateformes d'entraînement, périmètres de bug bounty). Le scanner le rappelle
> au lancement et refuse par défaut toute cible qui n'est pas locale.

## Contenu

| Fichier | Rôle |
|---|---|
| `web_vuln_scanner.py` | Scanner web défensif : en-têtes de sécurité, cookies, divulgation de versions, indices de XSS réfléchi et d'injection SQL |
| `test_web_vuln_scanner.py` | Suite de tests (12 tests) contre un mini serveur local volontairement mal configuré |
| `EXPLAIN.md` | Visite guidée du code + questions probables en entretien, pour pouvoir l'expliquer |
| `requirements.txt` | Dépendances (`requests`, `pytest`) |

## Installation

```bash
git clone https://github.com/abdelaziz-krarssi/python-security-tools.git
cd python-security-tools
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Utilisation

```bash
# Audit d'une cible locale (DVWA dans le lab Docker, par exemple)
python web_vuln_scanner.py http://localhost:8081/

# Audit d'une page avec paramètres (vérifie aussi réflexion et erreurs SQL)
python web_vuln_scanner.py "http://localhost:8081/vulnerabilities/sqli/?id=1&Submit=Submit"

# Rapport JSON pour archiver le résultat
python web_vuln_scanner.py http://localhost:3000/ --json-out rapport.json

# Cible publique : refusée par défaut, --allow-public uniquement avec autorisation écrite
python web_vuln_scanner.py https://mon-propre-site.example --allow-public
```

Exemple de sortie :

```
[MOYEN] cookies :: http://localhost:8081/ (cookie `PHPSESSID`)
        constat    : Attribut `httponly` absent.
        correction : Ajouter HttpOnly pour empêcher la lecture du cookie en JavaScript (limite l'impact d'un XSS).
```

Code de sortie : `0` = aucun constat, `1` = au moins un constat, `2` = erreur (cible refusée, injoignable...).

## Ce que le scanner vérifie

1. **En-têtes de sécurité** — CSP, X-Frame-Options / `frame-ancestors`, X-Content-Type-Options,
   Referrer-Policy, Permissions-Policy, HSTS (signalé en « info » tant que le site est en HTTP).
2. **Cookies** — attributs `HttpOnly`, `Secure`, `SameSite` sur chaque cookie posé.
3. **Divulgation** — en-têtes `Server`, `X-Powered-By`... qui révèlent des versions.
4. **Réflexion** — une chaîne unique et inoffensive est injectée dans chaque paramètre d'URL ;
   si elle revient telle quelle dans la page, l'entrée n'est pas encodée (condition d'un XSS réfléchi).
5. **Erreurs SQL** — une apostrophe est ajoutée à chaque paramètre ; un message d'erreur de base
   de données affiché est un indice fort d'injection SQL basée sur l'erreur.

Volontairement **peu intrusif** : requêtes GET uniquement, un User-Agent identifiable,
aucune charge utile d'exploitation. Ce n'est pas un outil d'attaque, c'est un outil d'audit
de configuration et de premier tri.

## Garde-fou de périmètre

Par défaut, seules les cibles **locales** passent : `localhost`, adresses privées
(10.x, 172.16.x, 192.168.x), IPv6 locales, domaines `.test` / `.local` / `.invalid`.
Toute autre cible est refusée sauf `--allow-public` explicite.

## Tests

```bash
python -m pytest -v   # 12 tests, serveur de test local, aucune cible externe
```

## Limites assumées

- Pas d'exploration de site : il faut donner l'URL (et ses paramètres) à auditer.
- Les vérifications actives ne couvrent que les paramètres de la query string.
- Un constat est un **indice**, pas une preuve : la confirmation se fait à la main
  (cf. `EXPLAIN.md`, section « Limites et faux positifs »).

## Licence

MIT — voir `LICENSE`.
