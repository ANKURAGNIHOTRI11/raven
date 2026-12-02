"""Download and verify official NVD JSON 2.0 yearly gzip feeds."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
from pathlib import Path
from typing import Any

import httpx

BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
USER_AGENT = "RAVEN-NVD-Feed-Sync/1.0"
CHUNK_SIZE = 1024 * 1024


def parse_meta(content: str) -> dict[str, Any]:
    """Parse NVD key:value metadata, preserving colons in timestamps."""
    values: dict[str, str] = {}

    for line in content.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip()] = value.strip()

    required = ("lastModifiedDate", "size", "gzSize", "sha256")
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise ValueError(f"NVD metadata is missing fields: {', '.join(missing)}")

    try:
        size = int(values["size"])
        gz_size = int(values["gzSize"])
    except ValueError as exc:
        raise ValueError("NVD metadata contains an invalid size") from exc

    digest = values["sha256"].lower()
    if size < 0 or gz_size < 0:
        raise ValueError("NVD metadata contains a negative size")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("NVD metadata contains an invalid SHA-256 value")

    return {
        "lastModifiedDate": values["lastModifiedDate"],
        "size": size,
        "gzSize": gz_size,
        "sha256": digest,
    }


def verify_gzip(path: Path, meta: dict[str, Any]) -> bool:
    """Verify decompressed byte count and SHA-256 against NVD metadata."""
    digest = hashlib.sha256()
    uncompressed_size = 0

    try:
        with gzip.open(path, "rb") as source:
            while True:
                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break
                uncompressed_size += len(chunk)
                digest.update(chunk)
    except (OSError, EOFError):
        return False

    return (
        uncompressed_size == meta["size"]
        and digest.hexdigest() == meta["sha256"]
    )


def atomic_write_text(path: Path, content: str) -> None:
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def download_feed(
    client: httpx.Client,
    url: str,
    destination: Path,
    expected_gz_size: int,
) -> None:
    """Stream a gzip download to a temporary file and check compressed size."""
    temporary = destination.with_name(destination.name + ".part")
    downloaded = 0

    try:
        with client.stream(
            "GET",
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        ) as response:
            response.raise_for_status()

            with temporary.open("wb") as output:
                for chunk in response.iter_bytes(chunk_size=CHUNK_SIZE):
                    if not chunk:
                        continue
                    output.write(chunk)
                    downloaded += len(chunk)

                output.flush()
                os.fsync(output.fileno())

        if downloaded != expected_gz_size:
            raise RuntimeError(
                f"Compressed size mismatch: metadata={expected_gz_size}, "
                f"downloaded={downloaded}"
            )

        os.replace(temporary, destination)

    finally:
        temporary.unlink(missing_ok=True)


def sync_year(
    client: httpx.Client,
    year: int,
    output_dir: Path,
) -> str:
    stem = f"nvdcve-2.0-{year}"
    meta_url = f"{BASE_URL}/{stem}.meta"
    feed_url = f"{BASE_URL}/{stem}.json.gz"

    meta_path = output_dir / f"{stem}.meta"
    feed_path = output_dir / f"{stem}.json.gz"

    response = client.get(
        meta_url,
        headers={"User-Agent": USER_AGENT, "Accept": "text/plain"},
    )
    response.raise_for_status()

    remote_meta_text = response.text
    remote_meta = parse_meta(remote_meta_text)

    # A same-metadata local feed is reused only after local integrity verification.
    if feed_path.is_file() and meta_path.is_file():
        try:
            local_meta_text = meta_path.read_text(encoding="utf-8")
        except OSError:
            local_meta_text = ""

        if local_meta_text == remote_meta_text and verify_gzip(feed_path, remote_meta):
            return "unchanged"

    download_feed(
        client,
        feed_url,
        feed_path.with_name(feed_path.name + ".new"),
        remote_meta["gzSize"],
    )

    temporary_feed = feed_path.with_name(feed_path.name + ".new")
    try:
        if not verify_gzip(temporary_feed, remote_meta):
            raise RuntimeError(
                f"Uncompressed size or SHA-256 verification failed for {year}"
            )

        os.replace(temporary_feed, feed_path)
        atomic_write_text(meta_path, remote_meta_text)
    finally:
        temporary_feed.unlink(missing_ok=True)

    return "downloaded"


def main(argv=None, *, client=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--year", type=int, required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    if args.year < 2002:
        parser.error("NVD yearly feeds begin at 2002; use the 2002 feed for earlier CVEs")

    output_dir = Path(args.out).expanduser()
    output_dir.mkdir(parents=True, exist_ok=True)

    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            timeout=httpx.Timeout(180.0, connect=15.0),
            follow_redirects=True,
        )

    try:
        result = sync_year(client, args.year, output_dir)
        print(f"NVD year={args.year} status={result} directory={output_dir}")
        return 0
    except (httpx.HTTPError, OSError, ValueError, RuntimeError) as exc:
        raise SystemExit(f"NVD feed sync failed: {type(exc).__name__}: {exc}") from exc
    finally:
        if owns_client:
            client.close()


if __name__ == "__main__":
    raise SystemExit(main())
