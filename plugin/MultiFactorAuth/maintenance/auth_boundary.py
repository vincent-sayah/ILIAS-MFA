"""Read-only fingerprints of untouched native authentication boundary files."""
import hashlib
import os
import stat

from core_patch import require, git_blob

# Exact official tag blobs, fetched and independently checked against Git object IDs.
REFERENCES = {
    '10.2': {
        'components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontendHTTP.php':
            ('23fbbba91f49d6ef7863f3a836ad2d766f99a2d2', '48b4930983672e804114038c328733362087a508e1f5e2f259b09799e61f26a4'),
        'components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php':
            ('c037e5286c1518e264c6fedcd2ec0a110284e992', '883e82203bdd1213e9f1d89fbf2475c343c954e1cd2bb9abd6f5c7d6fc34741c'),
        'components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php':
            ('a7011a0cd3137858e2db37622178a38feb03167b', '4d1951c1140e55d4a4f4ff7de8b53eda6493ed0408673d41fbdfbfe1b82fa644'),
        'components/ILIAS/Authentication/classes/class.ilAuthStatus.php':
            ('2a177deda009088836cd1761e11211084cef544a', 'e5f64ad44bdf7cdbc92b30b146b8b2900ed3f94897e07497a8ee435fc2a4cf25'),
        'components/ILIAS/Authentication/classes/class.ilAuthUtils.php':
            ('8abe9b96a365d9b55b1853a08f96b5f806965294', 'f24ffb8a60ac5acf057b4a2326c9bd06dcb8d9c54f478231ec6d4966169f508f'),
        'components/ILIAS/Init/classes/class.ilInitialisation.php':
            ('c09eba2a475d4cf6e906477bd3cc224b1d0e0308', '80a0f37e01880caf5b5517d86a08a123ee911069af8f1c69d6fcd3ce0eea8ae6'),
    },
    '10.12': {
        'components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontendHTTP.php':
            ('23fbbba91f49d6ef7863f3a836ad2d766f99a2d2', '48b4930983672e804114038c328733362087a508e1f5e2f259b09799e61f26a4'),
        'components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php':
            ('c037e5286c1518e264c6fedcd2ec0a110284e992', '883e82203bdd1213e9f1d89fbf2475c343c954e1cd2bb9abd6f5c7d6fc34741c'),
        'components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php':
            ('a7011a0cd3137858e2db37622178a38feb03167b', '4d1951c1140e55d4a4f4ff7de8b53eda6493ed0408673d41fbdfbfe1b82fa644'),
        'components/ILIAS/Authentication/classes/class.ilAuthStatus.php':
            ('2a177deda009088836cd1761e11211084cef544a', 'e5f64ad44bdf7cdbc92b30b146b8b2900ed3f94897e07497a8ee435fc2a4cf25'),
        'components/ILIAS/Authentication/classes/class.ilAuthUtils.php':
            ('8abe9b96a365d9b55b1853a08f96b5f806965294', 'f24ffb8a60ac5acf057b4a2326c9bd06dcb8d9c54f478231ec6d4966169f508f'),
        'components/ILIAS/Init/classes/class.ilInitialisation.php':
            ('f0d2947d9be1b71e2c2dae485055c46fb4891d99', '5ebb64ca4569ad2bf5e113f25248a50276003ba2c7fda4d8c19c8e23b6e851bb'),
    },
}


def verify_boundary(root, version):
    require(version in REFERENCES, 'Version de frontière non reconnue.')
    for relative, (expected_git, expected_sha) in REFERENCES[version].items():
        path = os.path.join(root, relative)
        # Native files may still be owned by Apache on the isolated VM.
        # Never change ownership here; the production checklist requires a
        # separate full-tree hardening review. Reject links and special files.
        require(os.path.realpath(path) == path, 'Lien dans la frontière native : ' + relative)
        info = os.lstat(path)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1024 * 1024,
                'Fichier de frontière native invalide : ' + relative)
        with open(path, 'rb') as handle:
            data = handle.read(1024 * 1024 + 1)
        require(git_blob(data) == expected_git and hashlib.sha256(data).hexdigest() == expected_sha,
                'Frontière native modifiée : ' + relative)
        print('OK frontière native : ' + relative, flush=True)
