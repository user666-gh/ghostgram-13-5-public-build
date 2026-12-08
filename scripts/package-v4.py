import argparse
import plistlib
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile


BUNDLE_ID = "org.ghostgram.app"
SHARED_GROUP = f"group.{BUNDLE_ID}"


def run(*args, capture=False):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE if capture else None).stdout


def read_info(bundle):
    return plistlib.loads((bundle / "Info.plist").read_bytes())


def executable(bundle):
    return bundle / read_info(bundle)["CFBundleExecutable"]


def validate_binary(path):
    platform = run("xcrun", "vtool", "-arch", "arm64", "-show-build", str(path), capture=True)
    if not any(line.strip() == b"platform IOS" for line in platform.splitlines()):
        raise SystemExit(f"Expected an arm64 iPhoneOS binary: {path.name}")


def validate_extension_dependencies(app, extension):
    # Look up the app's embedded frameworks along the extension executable's actual rpaths.
    binary = executable(extension)
    commands = run("xcrun", "otool", "-l", str(binary), capture=True).decode().splitlines()
    rpaths = []
    for index, line in enumerate(commands):
        if line.strip() == "cmd LC_RPATH":
            path = commands[index + 2].strip().removeprefix("path ").rsplit(" (offset ", 1)[0]
            for prefix in ("@executable_path", "@loader_path"):
                path = path.replace(prefix, str(extension))
            rpaths.append(Path(path))

    links = run("xcrun", "otool", "-L", str(binary), capture=True).decode().splitlines()[1:]
    for line in links:
        path = line.strip().rsplit(" (compatibility version ", 1)[0]
        if not path.startswith("@rpath/"):
            continue
        path = path.removeprefix("@rpath/")
        if path.startswith("libswift"):
            continue  # iOS supplies Swift runtime dylibs.
        if not any((directory / path).is_file() for directory in rpaths):
            raise SystemExit(f"Missing Notification Service dependency: {path}")

    core = app / "Frameworks" / "TelegramCore.framework"
    if core.exists():
        validate_binary(executable(core))


def sign_for_resigning(bundle, entitlements, directory):
    path = directory / f"{bundle.name}.entitlements"
    path.write_bytes(plistlib.dumps(entitlements))
    run("codesign", "--force", "--sign", "-", "--timestamp=none",
        "--generate-entitlement-der", "--entitlements", str(path), str(bundle))
    # LC Sign reads entitlement requests from Mach-O signatures. The provisioning
    # profile and Apple signing identity will be provided at installation time.
    embedded = run("codesign", "-d", "--entitlements", ":-", str(bundle), capture=True)
    if plistlib.loads(embedded) != entitlements:
        raise SystemExit(f"Unexpected entitlements for {bundle.name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--aps-environment", choices=("development", "production"), required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        unpacked = directory / "ipa"
        run("ditto", "-x", "-k", str(args.input.resolve()), str(unpacked))
        apps = list((unpacked / "Payload").glob("*.app"))
        if len(apps) != 1 or read_info(apps[0]).get("CFBundleIdentifier") != BUNDLE_ID:
            raise SystemExit("Expected a single org.ghostgram.app application")
        (app,) = apps
        services = [
            bundle for bundle in (app / "PlugIns").glob("*.appex")
            if read_info(bundle).get("NSExtension", {}).get("NSExtensionPointIdentifier")
            == "com.apple.usernotifications.service"
        ]
        if len(services) != 1 or read_info(services[0]).get("CFBundleIdentifier") != f"{BUNDLE_ID}.NotificationService":
            raise SystemExit("Expected the Ghostgram Notification Service Extension")
        (service,) = services
        if read_info(service).get("CFBundleShortVersionString") != "13.5":
            raise SystemExit("Expected Notification Service Extension version 13.5")
        if list(app.rglob("embedded.mobileprovision")):
            raise SystemExit("The IPA unexpectedly contains a provisioning profile")
        if (app / "GhostgramTelegramAPI.plist").exists():
            raise SystemExit("The public IPA must not contain a private API configuration")

        xray = app / "Frameworks" / "GGXrayCore.framework"
        if read_info(xray).get("CFBundleIdentifier") != f"{BUNDLE_ID}.GGXrayCore":
            raise SystemExit("Expected the embedded Xray device framework")
        for bundle in (app, service, xray):
            validate_binary(executable(bundle))
        validate_extension_dependencies(app, service)

        group_entitlements = {"com.apple.security.application-groups": [SHARED_GROUP]}
        sign_for_resigning(service, group_entitlements, directory)
        sign_for_resigning(app, {
            **group_entitlements, "aps-environment": args.aps_environment,
        }, directory)
        run("ditto", "-c", "-k", "--norsrc", str(unpacked), str(args.output.resolve()))

    with ZipFile(args.output) as archive:
        if archive.testzip() is not None:
            raise SystemExit("Corrupt output IPA")
    print("Validated the Ghostgram 13.5 app, Notification Service Extension and Xray framework")


if __name__ == "__main__":
    main()
