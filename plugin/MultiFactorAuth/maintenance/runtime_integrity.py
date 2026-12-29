"""Integrity inventory of the staged runtime; no secrets or client data."""
import hashlib
import os

from core_patch import require, trusted, read_file

MODE_FILE = 'policy-mode.json'

def tree_digest(root):
    """Canonical SHA-256 of sorted relative file names and SHA-256 contents.

    The descriptor itself is excluded. It is checked separately against the
    root-only transaction and expected schema. Refuse unsafe entries, rather
    than following links or silently omitting unreadable paths.
    """
    trusted(root, directory=True)
    records = {}
    total = 0

    def onerror(error):
        raise error

    for parent, directories, files in os.walk(root, followlinks=False, onerror=onerror):
        for name in directories:
            trusted(os.path.join(parent, name), directory=True)
        for name in files:
            path = os.path.join(parent, name)
            info = trusted(path)
            relative = os.path.relpath(path, root)
            if relative == MODE_FILE:
                continue
            require(all(32 < ord(c) < 127 for c in relative), 'Nom de fichier runtime invalide.')
            total += info.st_size
            require(len(records) < 2048 and total <= 64 * 1024 * 1024,
                    'Inventaire du runtime hors limites.')
            records[relative] = hashlib.sha256(read_file(path)).hexdigest()
    require(bool(records), 'Runtime vide.')
    digest = hashlib.sha256()
    for relative in sorted(records):
        digest.update((relative + '\0' + records[relative] + '\n').encode('ascii'))
    return digest.hexdigest()
