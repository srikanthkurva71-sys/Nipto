#!/usr/bin/env python3
"""Prepare a generated Android project for owner-controlled release signing.

This script does not build an APK/AAB and does not upload anything. It only
writes the gitignored ``android/key.properties`` file and patches the generated
Gradle build so a later release build uses the owner's keystore. Passwords are
read from environment variables and are never printed.
"""

import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ANDROID = ROOT / "mobile" / "app" / "android"
BUILD = ANDROID / "app" / "build.gradle.kts"
KEY_PROPERTIES = ANDROID / "key.properties"

PROPERTIES_LOADER = """import java.util.Properties

val niptoReleaseKeystore = Properties().apply {
    load(rootProject.file("key.properties").inputStream())
}

"""
SIGNING_CONFIG = """    signingConfigs {
        create("release") {
            storeFile = file(niptoReleaseKeystore["storeFile"] as String)
            storePassword = niptoReleaseKeystore["storePassword"] as String
            keyAlias = niptoReleaseKeystore["keyAlias"] as String
            keyPassword = niptoReleaseKeystore["keyPassword"] as String
        }
    }

"""
DEBUG_SIGNING = 'signingConfig = signingConfigs.getByName("debug")'
RELEASE_SIGNING = 'signingConfig = signingConfigs.getByName("release")'


class SigningSetupError(Exception):
    """Raised when release signing inputs or generated files are invalid."""


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value.strip():
        raise SigningSetupError(f"Missing required environment variable {name}.")
    return value.strip()


def _property_value(value: str) -> str:
    """Escape a value for a Java properties file without altering its content."""
    return (
        value.replace("\\", "\\\\")
        .replace(":", "\\:")
        .replace("=", "\\=")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def build_key_properties(
    keystore: Path,
    store_password: str,
    key_alias: str,
    key_password: str,
) -> str:
    """Return the gitignored Gradle properties file content."""
    if not keystore.is_file():
        raise SigningSetupError(f"Keystore does not exist: {keystore}")
    if ROOT in keystore.resolve().parents or keystore.resolve() == ROOT:
        raise SigningSetupError(
            "Keystore must be stored outside the repository, even though the "
            "file is gitignored."
        )
    if not key_alias.strip():
        raise SigningSetupError("Release key alias must not be blank.")
    values = {
        "storeFile": keystore.resolve().as_posix(),
        "storePassword": store_password,
        "keyAlias": key_alias.strip(),
        "keyPassword": key_password,
    }
    return "".join(
        f"{name}={_property_value(value)}\n" for name, value in values.items()
    )


def configure_build(build: str) -> str:
    """Patch the generated Gradle build to use the release signing config."""
    if PROPERTIES_LOADER not in build:
        android = re.search(r"^android\s*\{", build, flags=re.MULTILINE)
        if android is None:
            raise SigningSetupError("Could not find the android configuration block.")
        build = build[: android.start()] + PROPERTIES_LOADER + build[android.start() :]

    if "create(\"release\")" not in build:
        build_types = re.search(r"^    buildTypes\s*\{", build, flags=re.MULTILINE)
        if build_types is None:
            raise SigningSetupError("Could not find the buildTypes configuration block.")
        build = (
            build[: build_types.start()]
            + SIGNING_CONFIG
            + build[build_types.start() :]
        )

    if RELEASE_SIGNING not in build:
        if DEBUG_SIGNING not in build:
            raise SigningSetupError(
                "Could not find the generated debug signing configuration."
            )
        build = build.replace(DEBUG_SIGNING, RELEASE_SIGNING, 1)
    return build


def main() -> int:
    if not BUILD.is_file():
        print(
            "Generated Android platform files are missing. Run "
            "scripts/configure_android_platform.py first.",
            file=sys.stderr,
        )
        return 1

    try:
        keystore = Path(_required_env("NIPTO_RELEASE_KEYSTORE")).expanduser()
        store_password = _required_env("NIPTO_RELEASE_STORE_PASSWORD")
        key_password = _required_env("NIPTO_RELEASE_KEY_PASSWORD")
        key_alias = _required_env("NIPTO_RELEASE_KEY_ALIAS")
        properties = build_key_properties(
            keystore, store_password, key_alias, key_password
        )
        build = configure_build(BUILD.read_text(encoding="utf-8"))
    except (OSError, SigningSetupError) as error:
        print(f"Could not configure release signing: {error}", file=sys.stderr)
        return 1

    KEY_PROPERTIES.write_text(properties, encoding="utf-8")
    BUILD.write_text(build, encoding="utf-8")
    print(
        "Configured owner-controlled release signing. No APK, AAB or upload was created."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
