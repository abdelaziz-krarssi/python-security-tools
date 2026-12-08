#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
web_vuln_scanner.py — scanner web défensif (audit de base, peu intrusif).

Vérifications réalisées (requêtes GET uniquement) :

  1. En-têtes de sécurité HTTP manquants (CSP, HSTS, X-Frame-Options, ...).
  2. Attributs de cookies absents (Secure, HttpOnly, SameSite).
  3. Divulgation de versions dans les en-têtes (Server, X-Powered-By).
  4. Réflexion d'une entrée utilisateur (indice possible de XSS réfléchi).
  5. Messages d'erreur SQL affichés (indice possible d'injection SQL).

USAGE AUTORISÉ UNIQUEMENT : ce script ne doit tourner que sur des systèmes
que je possède ou pour lesquels j'ai une autorisation écrite (machines
d'entraînement comme DVWA / Juice Shop, labs, périmètres de bug bounty...).
Par défaut, seules les cibles LOCALES sont acceptées (localhost, adresses
privées, domaines .test/.local/.invalid). L'option --allow-public lève cette
limite : à n'utiliser qu'avec une autorisation explicite.

Code de sortie : 0 = aucun constat ; 1 = au moins un constat ; 2 = erreur.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import secrets
import sys
from dataclasses import dataclass, asdict
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import requests

VERSION = "1.0.0"
USER_AGENT = f"scanner-web-defensif/{VERSION} (usage autorise uniquement)"
DELAI_DEFAUT = 10  # secondes

AVERTISSEMENT = (
    "Rappel : n'utiliser ce scanner que sur des cibles autorisées "
    "(vos machines, labs, plateformes d'entraînement)."
)

# ---------------------------------------------------------------------------
# Modèle de constat
# ---------------------------------------------------------------------------

@dataclass
class Constat:
    """Un constat d'audit : la vérification, ce qui a été observé, et la correction."""
    verification: str  # nom de la vérification (ex. "entetes-securite")
    severite: str      # "info" | "faible" | "moyen" | "eleve"
    cible: str         # URL ou paramètre concerné
    detail: str        # ce que le scanner a observé
    remediation: str   # piste de correction


# ---------------------------------------------------------------------------
# Garde-fou de périmètre (la partie la plus importante du script)
# ---------------------------------------------------------------------------

_SUFFIXES_LOCAUX = (".test", ".local", ".invalid", ".example", ".localhost")


def hote_autorise(hote: str, autoriser_public: bool = False) -> bool:
    """Vrai si la cible est locale, ou si une cible publique est explicitement assumée."""
    hote = (hote or "").strip().lower().strip("[]")  # retire les [] des IPv6 littérales
    if not hote:
        return False
    if hote == "localhost" or hote.endswith(_SUFFIXES_LOCAUX):
        return True
    try:
        ip = ipaddress.ip_address(hote)
    except ValueError:
        # Nom de domaine non résolvable ici : public par prudence.
        return autoriser_public
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return True
    return autoriser_public


# ---------------------------------------------------------------------------
# Petites aides HTTP
# ---------------------------------------------------------------------------

def _session() -> requests.Session:
    """Session HTTP avec un User-Agent honnête (pas de camouflage)."""
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    return s


def _get(session: requests.Session, url: str, delai: float) -> requests.Response:
    """GET avec délai d'attente explicite : un scanner ne doit pas rester pendu."""
    return session.get(url, timeout=delai, allow_redirects=True)


# ---------------------------------------------------------------------------
# 1. En-têtes de sécurité
# ---------------------------------------------------------------------------

# nom d'en-tête -> (sévérité, explication, piste de correction)
ENTETES_SECURITE = {
    "content-security-policy": (
        "moyen",
        "Sans CSP, le navigateur n'a pas de règles limitant les sources de scripts.",
        "Définir une Content-Security-Policy restrictive (ex. default-src 'self') puis la durcir.",
    ),
    "x-frame-options": (
        "moyen",
        "La page peut être intégrée dans une iframe (risque de détournement de clics).",
        "Renvoyer X-Frame-Options: DENY/SAMEORIGIN ou frame-ancestors dans la CSP.",
    ),
    "x-content-type-options": (
        "faible",
        "Le navigateur peut deviner le type d'un fichier (risque de sniffing MIME).",
        "Renvoyer X-Content-Type-Options: nosniff.",
    ),
    "referrer-policy": (
        "faible",
        "L'URL d'origine (avec ses paramètres) peut fuiter vers des sites tiers.",
        "Renvoyer Referrer-Policy: no-referrer ou strict-origin-when-cross-origin.",
    ),
    "permissions-policy": (
        "info",
        "Les API sensibles du navigateur (caméra, micro, géolocalisation) ne sont pas restreintes.",
        "Renvoyer une Permissions-Policy qui désactive ce qui n'est pas utilisé.",
    ),
    "strict-transport-security": (
        "moyen",
        "Rien ne force le navigateur à rester en HTTPS.",
        "Renvoyer Strict-Transport-Security avec un max-age long (site en HTTPS).",
    ),
}


def verifier_entetes(reponse: requests.Response, url: str) -> list[Constat]:
    """Repère les en-têtes de sécurité absents de la réponse."""
    entetes = reponse.headers  # dictionnaire insensible à la casse
    csp = entetes.get("content-security-policy", "").lower()
    constats: list[Constat] = []
    for nom, (severite, explication, correction) in ENTETES_SECURITE.items():
        if nom in entetes:
            continue
        # frame-ancestors (CSP) est l'équivalent moderne de X-Frame-Options.
        if nom == "x-frame-options" and "frame-ancestors" in csp:
            continue
        # HSTS n'a de sens qu'en HTTPS : en HTTP local, simple note d'information.
        if nom == "strict-transport-security" and urlsplit(url).scheme != "https":
            constats.append(Constat(
                "entetes-securite", "info", url,
                "HSTS absent (attendu tant que le site est en HTTP).",
                "Activer HSTS dès que le HTTPS est en place.",
            ))
            continue
        constats.append(Constat(
            "entetes-securite", severite, url,
            f"En-tête `{nom}` absent. {explication}", correction,
        ))
    return constats


# ---------------------------------------------------------------------------
# 2. Attributs de cookies
# ---------------------------------------------------------------------------

def _entetes_set_cookie(reponse: requests.Response) -> list[str]:
    """Renvoie chaque en-tête Set-Cookie brut (requests les fusionne sinon)."""
    brut = getattr(reponse, "raw", None)
    if brut is not None and hasattr(brut.headers, "getlist"):
        return list(brut.headers.getlist("Set-Cookie"))
    valeur = reponse.headers.get("Set-Cookie")
    return [valeur] if valeur else []


def verifier_cookies(reponse: requests.Response, url: str) -> list[Constat]:
    """Vérifie les attributs de sécurité de chaque cookie posé par la cible."""
    constats: list[Constat] = []
    for entete in _entetes_set_cookie(reponse):
        nom_cookie = entete.split("=", 1)[0].strip() or "(sans nom)"
        bas = entete.lower()
        for attribut, severite, correction in (
            ("httponly", "moyen",
             "Ajouter HttpOnly pour empêcher la lecture du cookie en JavaScript (limite l'impact d'un XSS)."),
            ("secure", "moyen",
             "Ajouter Secure pour que le cookie ne parte que sur HTTPS."),
            ("samesite", "faible",
             "Ajouter SameSite=Lax ou Strict pour limiter les requêtes inter-sites (CSRF)."),
        ):
            if attribut not in bas:
                constats.append(Constat(
                    "cookies", severite, f"{url} (cookie `{nom_cookie}`)",
                    f"Attribut `{attribut}` absent.", correction,
                ))
    return constats


# ---------------------------------------------------------------------------
# 3. Divulgation d'informations
# ---------------------------------------------------------------------------

def verifier_divulgation(reponse: requests.Response, url: str) -> list[Constat]:
    """Repère les en-têtes qui révèlent des versions (aide à la reconnaissance)."""
    constats: list[Constat] = []
    for nom in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        valeur = reponse.headers.get(nom)
        if valeur:
            constats.append(Constat(
                "divulgation", "info", url,
                f"L'en-tête `{nom}` révèle : {valeur!r}.",
                "Masquer ou généraliser cet en-tête côté serveur ou proxy inverse.",
            ))
    return constats


# ---------------------------------------------------------------------------
# 4 et 5. Vérifications actives légères sur les paramètres d'URL
# ---------------------------------------------------------------------------

def _variantes_param(url: str, valeur_test: str) -> list[tuple[str, str]]:
    """Une variante de l'URL par paramètre de query, valeur remplacée par valeur_test."""
    parties = urlsplit(url)
    params = parse_qsl(parties.query, keep_blank_values=True)
    variantes: list[tuple[str, str]] = []
    for i, (nom, _valeur) in enumerate(params):
        copie = list(params)
        copie[i] = (nom, valeur_test)
        variantes.append((nom, urlunsplit(parties._replace(query=urlencode(copie)))))
    return variantes


# Messages d'erreur classiques renvoyés par les bases de données.
MARQUEURS_SQL = [re.compile(motif, re.IGNORECASE) for motif in (
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"mysqli?_",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"ora-\d{5}",
    r"postgresql.*error",
    r"sqlite3?\.",
    r"syntax error.*sql",
    r"odbc.*driver",
    r"jdbc",
)]


def verifier_reflexion(session: requests.Session, url: str, delai: float) -> list[Constat]:
    """Injecte une chaîne unique et inoffensive ; si elle revient telle quelle,
    l'entrée n'est pas encodée (condition d'un XSS réfléchi)."""
    constats: list[Constat] = []
    canari = "wvs" + secrets.token_hex(4)  # unique : pas de faux positif avec le contenu normal
    for nom_param, url_test in _variantes_param(url, canari):
        try:
            rep = _get(session, url_test, delai)
        except requests.RequestException as exc:
            constats.append(Constat("reflexion", "info", url_test,
                                    f"Requête impossible : {exc}",
                                    "Vérifier que la cible est joignable."))
            continue
        if canari in rep.text:
            constats.append(Constat(
                "reflexion", "moyen", url_test,
                f"Le paramètre `{nom_param}` est répercuté tel quel dans la réponse.",
                "Encoder systématiquement toute donnée affichée (échappement HTML) et ajouter une CSP.",
            ))
    return constats


def verifier_erreurs_sql(session: requests.Session, url: str, delai: float) -> list[Constat]:
    """Ajoute une apostrophe à chaque paramètre ; un message d'erreur de base
    de données affiché est un indice fort d'injection SQL basée sur l'erreur."""
    constats: list[Constat] = []
    for nom_param, url_test in _variantes_param(url, "1'"):
        try:
            rep = _get(session, url_test, delai)
        except requests.RequestException as exc:
            constats.append(Constat("sql-erreur", "info", url_test,
                                    f"Requête impossible : {exc}",
                                    "Vérifier que la cible est joignable."))
            continue
        for motif in MARQUEURS_SQL:
            if motif.search(rep.text):
                constats.append(Constat(
                    "sql-erreur", "eleve", url_test,
                    f"Le paramètre `{nom_param}` provoque un message d'erreur de base de données.",
                    "Utiliser des requêtes préparées (paramétrées) partout et des messages "
                    "d'erreur génériques en production.",
                ))
                break  # un seul constat par paramètre
    return constats


# ---------------------------------------------------------------------------
# Orchestration et affichage
# ---------------------------------------------------------------------------

VERIFICATIONS = ("entetes", "cookies", "divulgation", "reflexion", "sql")


def analyser(url: str,
             session: requests.Session | None = None,
             delai: float = DELAI_DEFAUT,
             verifications: tuple[str, ...] = VERIFICATIONS,
             autoriser_public: bool = False) -> list[Constat]:
    """Lance l'audit complet d'une URL et renvoie la liste des constats.

    Lève ValueError si l'URL est invalide et PermissionError si la cible
    sort du périmètre autorisé (voir hote_autorise).
    """
    parties = urlsplit(url)
    if parties.scheme not in ("http", "https") or not parties.hostname:
        raise ValueError(
            f"URL invalide : {url!r} (attendu : http(s)://hote[/chemin][?param=valeur])"
        )
    if not hote_autorise(parties.hostname, autoriser_public):
        raise PermissionError(
            f"{parties.hostname} n'est pas une cible locale. Pour une cible publique, "
            "relancer avec --allow-public (autorisation écrite requise)."
        )

    session = session or _session()
    constats: list[Constat] = []

    reponse = _get(session, url, delai)
    if "entetes" in verifications:
        constats += verifier_entetes(reponse, url)
    if "cookies" in verifications:
        constats += verifier_cookies(reponse, url)
    if "divulgation" in verifications:
        constats += verifier_divulgation(reponse, url)
    if "reflexion" in verifications:
        constats += verifier_reflexion(session, url, delai)
    if "sql" in verifications:
        constats += verifier_erreurs_sql(session, url, delai)
    return constats


_ORDRE_SEVERITE = {"eleve": 0, "moyen": 1, "faible": 2, "info": 3}


def afficher(constats: list[Constat]) -> None:
    """Affichage console lisible, trié par sévérité."""
    if not constats:
        print("Aucun constat : les vérifications de base passent.")
        return
    for c in sorted(constats, key=lambda x: (_ORDRE_SEVERITE.get(x.severite, 9), x.verification)):
        print(f"[{c.severite.upper():5}] {c.verification} :: {c.cible}")
        print(f"        constat    : {c.detail}")
        print(f"        correction : {c.remediation}")
    print(f"\n{len(constats)} constat(s).")


def principal(argv: list[str] | None = None) -> int:
    analyseur = argparse.ArgumentParser(
        description="Scanner web défensif (audit de base). Usage autorisé uniquement.",
    )
    analyseur.add_argument("url", help="URL cible, ex. http://localhost:8081/?id=1")
    analyseur.add_argument("--checks", nargs="+", choices=VERIFICATIONS,
                           default=list(VERIFICATIONS),
                           help="sous-ensemble de vérifications à lancer")
    analyseur.add_argument("--timeout", type=float, default=DELAI_DEFAUT,
                           help="délai d'attente par requête (secondes)")
    analyseur.add_argument("--json-out", metavar="FICHIER",
                           help="écrit aussi le rapport en JSON dans FICHIER")
    analyseur.add_argument("--allow-public", action="store_true",
                           help="autorise une cible publique (autorisation écrite requise)")
    args = analyseur.parse_args(argv)

    print(AVERTISSEMENT)
    try:
        constats = analyser(
            args.url,
            delai=args.timeout,
            verifications=tuple(args.checks),
            autoriser_public=args.allow_public,
        )
    except PermissionError as exc:
        print(f"Cible refusée : {exc}", file=sys.stderr)
        return 2
    except (ValueError, requests.RequestException) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    afficher(constats)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump([asdict(c) for c in constats], f, ensure_ascii=False, indent=2)
        print(f"Rapport JSON écrit dans {args.json_out}")
    return 1 if constats else 0


if __name__ == "__main__":
    raise SystemExit(principal())
