"""Build a verified local SQLite index from an NVD 2.0 gzip feed."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

import orjson

CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$", re.I)
CHUNK_SIZE = 2000


def parse_meta(path: Path) -> dict[str, Any]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip()] = value.strip()

    required = ("lastModifiedDate", "size", "gzSize", "sha256")
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise ValueError(f"Metadata missing fields: {', '.join(missing)}")

    try:
        result = {
            "lastModifiedDate": values["lastModifiedDate"],
            "size": int(values["size"]),
            "gzSize": int(values["gzSize"]),
            "sha256": values["sha256"].lower(),
        }
    except ValueError as exc:
        raise ValueError("Invalid numeric metadata") from exc

    if result["size"] < 0 or result["gzSize"] < 0:
        raise ValueError("Negative feed size in metadata")
    if not re.fullmatch(r"[0-9a-f]{64}", result["sha256"]):
        raise ValueError("Invalid SHA-256 in metadata")

    return result


def clean_text(value: Any, limit: int = 100_000) -> str | None:
    if not isinstance(value, str):
        return None
    value = " ".join(value.split()).strip()
    if not value or "\x00" in value:
        return None
    return value[:limit]


def extract_record(item: Any) -> tuple | None:
    if not isinstance(item, dict):
        raise ValueError("Feed contains a non-object vulnerability record")

    cve = item.get("cve")
    if not isinstance(cve, dict):
        raise ValueError("Feed record has no CVE object")

    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not CVE_RE.fullmatch(cve_id):
        raise ValueError(f"Feed contains invalid CVE identifier: {cve_id!r}")

    descriptions = cve.get("descriptions", [])
    if not isinstance(descriptions, list):
        descriptions = []

    description = None
    for entry in descriptions:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("lang", "")).lower() == "en":
            description = clean_text(entry.get("value"))
            if description:
                break

    # Match the existing enrichment worker's source-backed title derivation.
    title = None
    if description:
        title = re.split(r"(?<=[.!?])\s+", description, maxsplit=1)[0][:240]

    raw_refs = cve.get("references", [])
    references = []
    seen = set()

    if isinstance(raw_refs, list):
        for ref in raw_refs:
            if not isinstance(ref, dict):
                continue
            url = ref.get("url")
            if not isinstance(url, str) or not url.startswith(("https://", "http://")):
                continue
            if url in seen:
                continue
            seen.add(url)
            tags = ref.get("tags", [])
            if not isinstance(tags, list):
                tags = []
            tags = [tag for tag in tags if isinstance(tag, str)]
            references.append({"url": url[:4096], "tags": tags})
            if len(references) >= 100:
                break

    return (
        cve_id.upper(),
        title,
        description,
        cve.get("published") if isinstance(cve.get("published"), str) else None,
        cve.get("lastModified") if isinstance(cve.get("lastModified"), str) else None,
        orjson.dumps(references).decode("utf-8"),
        clean_text(cve.get("sourceIdentifier"), 1000),
        clean_text(cve.get("vulnStatus"), 200),
        orjson.dumps(cve).decode("utf-8"),
    )


def verify_feed(feed_path: Path, meta: dict[str, Any]) -> bytes:
    actual_compressed_size = feed_path.stat().st_size
    if actual_compressed_size != meta["gzSize"]:
        raise ValueError(
            f"Compressed size mismatch: metadata={meta['gzSize']}, "
            f"file={actual_compressed_size}"
        )

    digest = hashlib.sha256()
    chunks = []
    total_size = 0

    with gzip.open(feed_path, "rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
            total_size += len(chunk)
            digest.update(chunk)

    if total_size != meta["size"]:
        raise ValueError(
            f"Uncompressed size mismatch: metadata={meta['size']}, "
            f"actual={total_size}"
        )

    actual_sha = digest.hexdigest()
    if actual_sha != meta["sha256"]:
        raise ValueError(
            f"SHA-256 mismatch: metadata={meta['sha256']}, actual={actual_sha}"
        )

    return b"".join(chunks)


def build_index(feed_path: Path, meta_path: Path, db_path: Path) -> dict[str, Any]:
    meta = parse_meta(meta_path)
    raw = verify_feed(feed_path, meta)
    payload = orjson.loads(raw)

    if not isinstance(payload, dict):
        raise ValueError("NVD feed root is not a JSON object")

    items = payload.get("vulnerabilities")
    declared_total = payload.get("totalResults")

    if not isinstance(items, list):
        raise ValueError("NVD feed has no vulnerabilities array")
    if type(declared_total) is not int or declared_total != len(items):
        raise ValueError(
            f"Feed count mismatch: totalResults={declared_total}, "
            f"records={len(items)}"
        )

    db_path.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{db_path.name}.",
        suffix=".tmp",
        dir=str(db_path.parent),
    )
    os.close(fd)
    temporary_path = Path(temporary_name)

    inserted = 0
    try:
        conn = sqlite3.connect(str(temporary_path))
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA temp_store=MEMORY")

            conn.executescript("""
                CREATE TABLE nvd_cve (
                    cve_id TEXT PRIMARY KEY,
                    title TEXT,
                    description TEXT,
                    published TEXT,
                    modified TEXT,
                    references_json TEXT NOT NULL,
                    source_identifier TEXT,
                    vuln_status TEXT,
                    raw_json TEXT NOT NULL
                );

                CREATE INDEX nvd_cve_published_idx
                    ON nvd_cve(published);

                CREATE TABLE feed_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """)

            batch = []
            with conn:
                for item in items:
                    record = extract_record(item)
                    if record is None:
                        continue
                    batch.append(record)

                    if len(batch) >= CHUNK_SIZE:
                        conn.executemany(
                            """INSERT INTO nvd_cve
                            (cve_id, title, description, published, modified,
                             references_json, source_identifier, vuln_status, raw_json)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            batch,
                        )
                        inserted += len(batch)
                        batch.clear()

                if batch:
                    conn.executemany(
                        """INSERT INTO nvd_cve
                        (cve_id, title, description, published, modified,
                         references_json, source_identifier, vuln_status, raw_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        batch,
                    )
                    inserted += len(batch)

                metadata = {
                    "feed": feed_path.name,
                    "feed_last_modified": meta["lastModifiedDate"],
                    "sha256": meta["sha256"],
                    "uncompressed_size": str(meta["size"]),
                    "compressed_size": str(meta["gzSize"]),
                    "feed_records": str(declared_total),
                    "indexed_records": str(inserted),
                }
                conn.executemany(
                    "INSERT INTO feed_metadata(key, value) VALUES (?, ?)",
                    list(metadata.items()),
                )

            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            final_count = conn.execute("SELECT COUNT(*) FROM nvd_cve").fetchone()[0]

            if integrity != "ok":
                raise RuntimeError(f"SQLite integrity check failed: {integrity}")
            if final_count != declared_total or inserted != declared_total:
                raise RuntimeError(
                    f"Index count mismatch: declared={declared_total}, "
                    f"inserted={inserted}, final={final_count}"
                )
        finally:
            conn.close()

        os.replace(temporary_path, db_path)

    finally:
        temporary_path.unlink(missing_ok=True)

    return {
        "feed_records": declared_total,
        "indexed_records": inserted,
        "database": str(db_path),
        "sha256": meta["sha256"],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--feed", required=True)
    parser.add_argument("--meta", required=True)
    parser.add_argument("--db", required=True)
    args = parser.parse_args(argv)

    result = build_index(
        Path(args.feed),
        Path(args.meta),
        Path(args.db),
    )
    print(orjson.dumps(result, option=orjson.OPT_INDENT_2).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
