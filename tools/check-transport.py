#!/usr/bin/env python3
"""Unauthenticated TLS probe; never sends a password, cookie or TOTP."""
import argparse
import http.client
import re
import ssl
import sys
from urllib.parse import urlsplit, urljoin


def check(url, connection=http.client.HTTPSConnection):
    target = urlsplit(url)
    if (target.scheme not in ('http', 'https') or not target.hostname or
            target.username is not None or target.password is not None or target.query or target.fragment):
        raise ValueError('URL absolue sans identifiants, paramètres ni fragment requise.')
    if target.scheme == 'http':
        print('HTTP : qualification de production NON acquise. VM isolée uniquement ; aucune requête envoyée.')
        return 2
    port = target.port or 443
    context = ssl.create_default_context()
    conn = connection(target.hostname, port, context=context, timeout=10)
    try:
        conn.connect()
        if conn.sock.version() not in ('TLSv1.2', 'TLSv1.3'):
            print('REFUS : version TLS trop ancienne.')
            return 1
        print('OK : certificat et nom du serveur vérifiés ; TLS 1.2 ou 1.3.')
        conn.request('GET', target.path or '/', headers={'Accept': 'text/html', 'Cache-Control': 'no-cache'})
        response = conn.getresponse()
        if not (200 <= response.status < 400):
            print('REFUS : réponse HTTP non concluante.')
            return 1
        location = response.getheader('Location')
        if 300 <= response.status < 400:
            redirected = urlsplit(urljoin(url, location or ''))
            if (not location or redirected.scheme != 'https' or redirected.hostname != target.hostname or
                    (redirected.port or 443) != port or redirected.username is not None or redirected.password is not None):
                print('REFUS : redirection hors origine HTTPS ; non suivie.')
                return 1
            print('Redirection HTTPS de même origine ; non suivie.')
        hsts = response.getheader('Strict-Transport-Security') or ''
        match = re.search(r'(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)', hsts, re.I)
        good = bool(match and int(match.group(1)) > 0)
        print('HSTS : ' + ('présent' if good else 'absent/invalide (à qualifier)'))
        sessions = []
        for name, value in response.getheaders():
            if name.lower() != 'set-cookie':
                continue
            parts = value.split(';')
            name, sep, _ = parts[0].strip().partition('=')
            if name != 'PHPSESSID' or not sep:
                continue
            # Explicit parsing of the flags for compatibility with the
            # Python 3.6 http.cookies implementation (no SameSite support).
            attributes = {}
            duplicate = False
            for part in parts[1:]:
                key, eq, val = part.strip().partition('=')
                key = key.strip().lower()
                if key in attributes:
                    duplicate = True
                attributes[key] = val.strip().lower() if eq else None
            sessions.append(not duplicate and 'secure' in attributes and attributes['secure'] is None
                            and 'httponly' in attributes and attributes['httponly'] is None
                            and attributes.get('samesite') in ('lax','strict'))
        if not sessions:
            print('Cookie PHPSESSID non observé : vérifier dans le navigateur après connexion.')
        elif not all(sessions):
            print('REFUS : attributs Secure/HttpOnly/SameSite du cookie de session à corriger.')
            return 1
        else:
            print('OK : attributs du cookie PHPSESSID observés, sans afficher sa valeur.')
        print('Sonde partielle : vérifier aussi HTTP→HTTPS, parcours authentifiés et autres cookies.')
        return 0 if good and sessions else 2
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url')
    args=parser.parse_args()
    try:
        return check(args.url)
    except (OSError, ValueError, http.client.HTTPException):
        # Do not log request/response data or error strings potentially
        # containing URL fragments, cookies or other sensitive material.
        print('REFUS : URL, connexion, certificat ou réponse non vérifiable.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
