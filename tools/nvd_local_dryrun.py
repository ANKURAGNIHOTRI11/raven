import argparse
import asyncio
import json
import os
import sqlite3
from datetime import datetime, timezone

import asyncpg

QUERY = """
SELECT cve_id, title, description, published, modified, references_json
FROM vulnerabilities
WHERE cve_id LIKE $1
  AND cve_id ~* '^CVE-[0-9]{4}-[0-9]{4,7}$'
  AND (
      NULLIF(BTRIM(title), '') IS NULL
      OR UPPER(BTRIM(title)) = UPPER(BTRIM(cve_id))
      OR NULLIF(BTRIM(description), '') IS NULL
      OR published IS NULL
      OR modified IS NULL
      OR references_json IS NULL
      OR references_json IN ('null'::jsonb, '[]'::jsonb, '{}'::jsonb)
  )
ORDER BY cve_id
LIMIT $2
"""


def valid_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return False
    value = value.strip()
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return True
    except ValueError:
        return False


def missing_references(value):
    if value is None:
        return True
    if isinstance(value, str):
        if value.strip().casefold() in ("", "null", "[]", "{}"):
            return True
        try:
            value = json.loads(value)
        except ValueError:
            return True
    return value == [] or value == {}


async def run(args):
    dsn = os.environ.get("RAVEN_PG_DSN")
    if not dsn:
        raise RuntimeError("RAVEN_PG_DSN is not set")

    sqlite_path = args.sqlite_db
    if not os.path.isfile(sqlite_path):
        raise RuntimeError(f"SQLite index not found: {sqlite_path}")

    local_db = sqlite3.connect(
        f"file:{sqlite_path}?mode=ro", uri=True
    )
    local_db.row_factory = sqlite3.Row

    pg = await asyncpg.connect(dsn, command_timeout=120)

    report = {
        "mode": "READ_ONLY_DRY_RUN",
        "year": args.year,
        "selected": 0,
        "found_in_nvd": 0,
        "not_found_in_nvd": 0,
        "missing_fields": {
            "title": 0,
            "description": 0,
            "published": 0,
            "modified": 0,
            "references": 0
        },
        "nvd_can_fill": {
            "title": 0,
            "description": 0,
            "published": 0,
            "modified": 0,
            "references": 0
        },
        "records_with_local_fill": 0,
        "no_local_fill": 0,
        "sample": []
    }

    try:
        rows = await pg.fetch(
            QUERY,
            f"CVE-{args.year}-%",
            args.limit
        )

        report["selected"] = len(rows)

        for row in rows:
            cve_id = row["cve_id"]

            local = local_db.execute(
                """
                SELECT title, description, published, modified,
                       references_json
                FROM nvd_cve
                WHERE cve_id = ?
                """,
                (cve_id.upper(),)
            ).fetchone()

            if local is None:
                report["not_found_in_nvd"] += 1
                continue

            report["found_in_nvd"] += 1
            fields = []

            current_title = (row["title"] or "").strip()
            current_description = (row["description"] or "").strip()

            missing = {
                "title": (
                    not current_title
                    or current_title.casefold() == cve_id.casefold()
                ),
                "description": not current_description,
                "published": row["published"] is None,
                "modified": row["modified"] is None,
                "references": missing_references(row["references_json"])
            }

            available = {
                "title": bool(local["title"]),
                "description": bool(local["description"]),
                "published": valid_timestamp(local["published"]),
                "modified": valid_timestamp(local["modified"]),
                "references": bool(json.loads(
                    local["references_json"] or "[]"
                ))
            }

            for field in missing:
                if missing[field]:
                    report["missing_fields"][field] += 1
                    if available[field]:
                        report["nvd_can_fill"][field] += 1
                        fields.append(field)

            if fields:
                report["records_with_local_fill"] += 1
                if len(report["sample"]) < args.sample:
                    report["sample"].append({
                        "cve_id": cve_id,
                        "fields": fields
                    })
            else:
                report["no_local_fill"] += 1

    finally:
        await pg.close()
        local_db.close()

    print(json.dumps(report, indent=2))
    print("\nREAD-ONLY: No PostgreSQL records or audit entries were changed.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--year", type=int, default=2026)
    parser.add_argument(
        "--sqlite-db",
        default="/local_scratch/raven/enrichment-index/nvd-2026.sqlite"
    )
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--sample", type=int, default=10)
    args = parser.parse_args()

    if args.year < 2002 or args.year > 2099:
        parser.error("Year must be between 2002 and 2099")
    if not 1 <= args.limit <= 10000:
        parser.error("Limit must be between 1 and 10000")
    if not 0 <= args.sample <= 100:
        parser.error("Sample must be between 0 and 100")

    asyncio.run(run(args))


if __name__ == "__main__":
    main()
