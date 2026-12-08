# -*- coding: utf-8 -*-
"""
Tests de web_vuln_scanner.py contre un mini serveur HTTP local.

Le serveur de test expose volontairement :
  /ok       -> en-têtes et cookies correctement configurés
  /bad      -> sans en-têtes de sécurité, cookie sans attributs
  /reflect  -> répercute le paramètre q dans la page
  /clean    -> ne répercute rien
  /err      -> affiche une erreur SQL si le paramètre id contient une apostrophe

Lancer : python -m pytest -v
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qsl

import pytest

import web_vuln_scanner as wvs


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence les journaux pendant les tests
        pass

    def _repondre(self, corps, entetes=None, cookies=None, statut=200):
        data = corps.encode("utf-8")
        self.send_response(statut)
        for k, v in (entetes or {}).items():
            self.send_header(k, v)
        for c in (cookies or []):
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parties = urlsplit(self.path)
        params = dict(parse_qsl(parties.query))
        if parties.path == "/ok":
            self._repondre("<h1>ok</h1>", entetes={
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
                "Strict-Transport-Security": "max-age=63072000",
            }, cookies=["session=abc; Path=/; HttpOnly; Secure; SameSite=Strict"])
        elif parties.path == "/bad":
            self._repondre("<h1>bad</h1>", cookies=["session=abc; Path=/"])
        elif parties.path == "/reflect":
            self._repondre(f"<p>résultat : {params.get('q', '')}</p>")
        elif parties.path == "/clean":
            self._repondre("<p>rien à voir</p>")
        elif parties.path == "/err":
            if "'" in params.get("id", ""):
                self._repondre(
                    "You have an error in your SQL syntax near ''1''' at line 1",
                    statut=500,
                )
            else:
                self._repondre("<p>produit</p>")
        else:
            self._repondre("inconnu", statut=404)


@pytest.fixture(scope="module")
def serveur():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    fil = threading.Thread(target=httpd.serve_forever, daemon=True)
    fil.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


# --- Garde-fou de périmètre -------------------------------------------------

def test_garde_fou_accepte_le_local():
    assert wvs.hote_autorise("localhost")
    assert wvs.hote_autorise("127.0.0.1")
    assert wvs.hote_autorise("::1")
    assert wvs.hote_autorise("10.0.0.5")
    assert wvs.hote_autorise("192.168.1.20")
    assert wvs.hote_autorise("app.test")
    assert wvs.hote_autorise("wiki.local")


def test_garde_fou_refuse_le_public_sans_option():
    assert not wvs.hote_autorise("example.com")
    assert not wvs.hote_autorise("8.8.8.8")
    assert wvs.hote_autorise("example.com", autoriser_public=True)


def test_analyser_bloque_une_cible_publique():
    with pytest.raises(PermissionError):
        wvs.analyser("http://example.com/")


# --- En-têtes de sécurité ---------------------------------------------------

def test_entetes_manquants_detectes(serveur):
    rep = wvs._get(wvs._session(), serveur + "/bad", 5)
    details = " ".join(c.detail for c in wvs.verifier_entetes(rep, serveur + "/bad"))
    for nom in ("content-security-policy", "x-frame-options",
                "x-content-type-options", "referrer-policy"):
        assert nom in details


def test_entetes_corrects_pas_de_constat_bloquant(serveur):
    rep = wvs._get(wvs._session(), serveur + "/ok", 5)
    constats = wvs.verifier_entetes(rep, serveur + "/ok")
    assert all(c.severite == "info" for c in constats)


# --- Cookies ----------------------------------------------------------------

def test_cookie_sans_attributs(serveur):
    rep = wvs._get(wvs._session(), serveur + "/bad", 5)
    constats = wvs.verifier_cookies(rep, serveur + "/bad")
    assert len(constats) == 3  # HttpOnly, Secure, SameSite


def test_cookie_bien_configure(serveur):
    rep = wvs._get(wvs._session(), serveur + "/ok", 5)
    assert wvs.verifier_cookies(rep, serveur + "/ok") == []


# --- Réflexion (indice XSS) --------------------------------------------------

def test_reflexion_detectee(serveur):
    constats = wvs.verifier_reflexion(wvs._session(), serveur + "/reflect?q=bonjour", 5)
    assert len(constats) == 1
    assert constats[0].severite == "moyen"
    assert "`q`" in constats[0].detail


def test_pas_de_reflexion(serveur):
    assert wvs.verifier_reflexion(wvs._session(), serveur + "/clean?q=bonjour", 5) == []


# --- Erreur SQL --------------------------------------------------------------

def test_erreur_sql_detectee(serveur):
    constats = wvs.verifier_erreurs_sql(wvs._session(), serveur + "/err?id=1", 5)
    assert len(constats) == 1
    assert constats[0].severite == "eleve"


def test_pas_d_erreur_sql(serveur):
    assert wvs.verifier_erreurs_sql(wvs._session(), serveur + "/clean?id=1", 5) == []


# --- Analyse complète --------------------------------------------------------

def test_analyse_complete_et_json(serveur):
    constats = wvs.analyser(serveur + "/reflect?q=test")
    assert constats  # le serveur de test est volontairement imparfait
    # chaque constat doit être sérialisable en JSON (rapport --json-out)
    json.dumps([wvs.asdict(c) for c in constats], ensure_ascii=False)
