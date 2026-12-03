"""Offline cryptographic and release-selection regression checks."""
import base64
import importlib.util
import json
from pathlib import Path
import unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

source = Path(__file__).resolve().parents[1] / 'scripts' / 'build_manifest.py'
spec = importlib.util.spec_from_file_location('build_manifest', source)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
REPO = 'Jerion0802/jdhub-updates'


def asset(name):
    return {'name': name, 'browser_download_url': f'https://github.com/{REPO}/releases/download/v-test/{name}'}


def release(tag, *assets, draft=False, prerelease=False):
    return {'tag_name': tag, 'draft': draft, 'prerelease': prerelease, 'assets': list(assets)}


class ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.private = cls.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode()
        cls.public = cls.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)

    def run_catalog(self, releases):
        calls = []
        def fake_hash(url, magic):
            calls.append((url, magic))
            return ('f' * 64, 12345)
        envelope = m.build_catalog(REPO, 'fake-test-token', self.private, self.public,
                                   release_supplier=lambda: releases, asset_hasher=fake_hash)
        payload = base64.b64decode(envelope['payloadBase64'])
        signature = base64.b64decode(envelope['signatureBase64'])
        self.key.public_key().verify(signature, payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                     salt_length=32), hashes.SHA256())
        return json.loads(payload), calls, signature, payload

    def test_select_latest_per_component_and_ignore_drafts(self):
        published = [
            release('v1.20.2', asset('JDHub-v1.20.2.zip'), asset('JDWheel-ESP32-v4.31.4.bin')),
            release('v1.20.3', asset('JDHub-v1.20.3.zip')),
            release('v4.31.9', asset('JDWheel-ESP32-v4.31.9.bin'), prerelease=True),
            release('v2.0.0', asset('JDHub-ETS2-v2.0.0.dll')),
            release('v999.0.0', asset('JDHub-v999.0.0.zip'), draft=True),
            release('updates-stable', asset('JDHub-v888.0.0.zip')),
        ]
        payload, calls, _, _ = self.run_catalog(published)
        self.assertEqual([x['id'] for x in payload['releases']],
                         ['jd-hub', 'wheel-firmware', 'ets2-plugin'])
        self.assertEqual([x['version'] for x in payload['releases']],
                         ['1.20.3', '4.31.4', '2.0.0'])
        self.assertEqual([x[1] for x in calls], [b'PK', b'\xE9', b'MZ'])

    def test_numeric_version_ordering(self):
        data, _, _, _ = self.run_catalog([
            release('1', asset('JDHub-v1.9.9.zip')),
            release('2', asset('JDHub-v1.10.0.zip'))])
        self.assertEqual('1.10.0', data['releases'][0]['version'])

    def test_reject_foreign_domain(self):
        bad = asset('JDHub-v1.20.3.zip')
        bad['browser_download_url'] = 'https://evil.invalid/x.zip'
        with self.assertRaises(ValueError):
            self.run_catalog([release('v1.20.3', bad)])

    def test_no_published_assets_fails_closed(self):
        with self.assertRaises(ValueError):
            self.run_catalog([release('v1.20.3', asset('JDHub-v1.20.3.zip'), draft=True)])

    def test_wrong_publisher_key_fails(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        other_public = other.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):
            m.build_catalog(REPO, 'token', self.private, other_public,
                            release_supplier=lambda: [release('v1.20.3', asset('JDHub-v1.20.3.zip'))])

    def test_mutated_payload_invalidates_signature(self):
        _, _, signature, payload = self.run_catalog([release('v1.20.3', asset('JDHub-v1.20.3.zip'))])
        mutated = payload.replace(b'1.20.3', b'1.20.4')
        with self.assertRaises(Exception):
            self.key.public_key().verify(signature, mutated, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                             salt_length=32), hashes.SHA256())


if __name__ == '__main__':
    unittest.main()
