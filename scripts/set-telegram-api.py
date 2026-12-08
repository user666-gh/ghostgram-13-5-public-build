import argparse
from getpass import getpass
from pathlib import Path
import plistlib
import re
import shutil
from zipfile import ZIP_DEFLATED, ZipFile


def main():
    parser = argparse.ArgumentParser(description="Add your Telegram API credentials to a local IPA before signing.")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error("Choose a separate output IPA")

    with ZipFile(args.input) as source:
        apps = [
            name for name in source.namelist()
            if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", name)
        ]
        if len(apps) != 1 or plistlib.loads(source.read(apps[0])).get("CFBundleIdentifier") != "org.ghostgram.app":
            raise SystemExit("Expected one org.ghostgram.app application")
        credential_file = apps[0].removesuffix("Info.plist") + "GhostgramTelegramAPI.plist"

        raw_id = getpass("Telegram API ID: ").strip()
        api_hash = getpass("Telegram API hash: ").strip()
        if not re.fullmatch(r"[1-9][0-9]{0,9}", raw_id) or int(raw_id) > 2**31 - 1:
            raise SystemExit("Expected a positive signed 32-bit API ID")
        if not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
            raise SystemExit("Expected a 32-character hexadecimal API hash")
        payload = plistlib.dumps({"apiId": int(raw_id), "apiHash": api_hash})

        with args.output.open("xb") as file, ZipFile(file, "w", ZIP_DEFLATED) as destination:
            for entry in source.infolist():
                if entry.filename == credential_file:
                    continue
                with source.open(entry) as reader, destination.open(entry, "w") as writer:
                    shutil.copyfileobj(reader, writer)
            destination.writestr(credential_file, payload)

    print("Private IPA created. Sign it locally before installing.")


if __name__ == "__main__":
    main()
