import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import configure_android_release_signing as signing


SAMPLE_BUILD = """plugins {
    id("com.android.application")
}

android {
    namespace = "com.nipto.nipto"

    defaultConfig {
        applicationId = "com.nipto.nipto"
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}
"""


class ConfigureAndroidReleaseSigningTests(unittest.TestCase):
    def test_build_key_properties_escapes_secrets_and_uses_posix_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            keystore = Path(directory) / "nipto-release.jks"
            keystore.write_bytes(b"not a real keystore")
            with patch.object(signing, "ROOT", root):
                properties = signing.build_key_properties(
                    keystore, "a:b=c", "nipto", "line\\break"
                )
            expected_path = signing._property_value(keystore.as_posix())
            self.assertIn(f"storeFile={expected_path}\n", properties)
            self.assertIn("storePassword=a\\:b\\=c", properties)
            self.assertIn("keyPassword=line\\\\break", properties)
            self.assertIn("keyAlias=nipto", properties)

    def test_build_key_properties_refuses_keystore_inside_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            keystore_dir = root / "keys"
            keystore_dir.mkdir(parents=True)
            keystore = keystore_dir / "release.jks"
            keystore.write_bytes(b"not a real keystore")
            with patch.object(signing, "ROOT", root):
                with self.assertRaises(signing.SigningSetupError):
                    signing.build_key_properties(keystore, "pw", "alias", "pw")

    def test_configure_build_is_idempotent_and_selects_release_signing(self):
        once = signing.configure_build(SAMPLE_BUILD)
        twice = signing.configure_build(once)
        self.assertEqual(once, twice)
        self.assertIn('create("release")', once)
        self.assertIn(signing.PROPERTIES_LOADER, once)
        self.assertNotIn(signing.DEBUG_SIGNING, once)
        self.assertIn(signing.RELEASE_SIGNING, once)
        self.assertEqual(once.count("signingConfigs {"), 1)

    def test_main_writes_gitignored_properties_without_building(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            android = root / "mobile" / "app" / "android"
            app = android / "app"
            app.mkdir(parents=True)
            build = app / "build.gradle.kts"
            build.write_text(SAMPLE_BUILD, encoding="utf-8")
            key_properties = android / "key.properties"
            keystore = Path(directory) / "release.jks"
            keystore.write_bytes(b"not a real keystore")
            env = {
                "NIPTO_RELEASE_KEYSTORE": str(keystore),
                "NIPTO_RELEASE_STORE_PASSWORD": "store-secret",
                "NIPTO_RELEASE_KEY_PASSWORD": "key-secret",
                "NIPTO_RELEASE_KEY_ALIAS": "nipto",
            }
            with patch.object(signing, "ROOT", root), patch.object(
                signing, "BUILD", build
            ), patch.object(signing, "KEY_PROPERTIES", key_properties), patch.dict(
                os.environ, env, clear=True
            ):
                self.assertEqual(signing.main(), 0)
            written = key_properties.read_text(encoding="utf-8")
            self.assertIn("storePassword=store-secret", written)
            self.assertIn("keyPassword=key-secret", written)
            self.assertIn(signing.RELEASE_SIGNING, build.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
