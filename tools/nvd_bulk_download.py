"""Resumable paginated downloader for the NVD CVE API 2.0."""

import argparse
import json
import os
import time
from pathlib import Path

import httpx

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000


def page_path(out_dir, start):
    return out_dir / f"page_{start:08d}.json"


def read_page(path, start, page_size, expected_total=None):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None

    if not isinstance(data, dict):
        return None

    total = data.get("totalResults")
    vulnerabilities = data.get("vulnerabilities")

    if type(total) is not int or total < 0:
        return None
    if data.get("startIndex") != start:
        return None
    if not isinstance(vulnerabilities, list):
        return None
    if expected_total is not None and total != expected_total:
        return None

    expected_count = max(0, min(page_size, total - start))
    if len(vulnerabilities) != expected_count:
        return None

    return data


def write_page(path, data):
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def download_page(client, start, page_size, headers, expected_total=None):
    response = client.get(
        NVD_URL,
        params={
            "startIndex": start,
            "resultsPerPage": page_size,
        },
        headers=headers,
    )

    if response.status_code != 200:
        detail = (
            response.headers.get("message")
            or response.text[:300]
            or response.reason_phrase
        )
        raise SystemExit(
            f"NVD API request failed: HTTP {response.status_code}: {detail}"
        )

    try:
        data = response.json()
    except ValueError as exc:
        raise SystemExit("NVD returned invalid JSON") from exc

    if not isinstance(data, dict):
        raise SystemExit("NVD response is not a JSON object")

    total = data.get("totalResults")
    vulnerabilities = data.get("vulnerabilities")

    if type(total) is not int or total < 0:
        raise SystemExit("NVD response has invalid totalResults")

    if data.get("startIndex") != start:
        raise SystemExit("NVD response startIndex mismatch")

    if not isinstance(vulnerabilities, list):
        raise SystemExit("NVD response has invalid vulnerabilities array")

    if expected_total is not None and total != expected_total:
        raise SystemExit("NVD totalResults changed during download")

    expected_count = max(0, min(page_size, total - start))
    if len(vulnerabilities) != expected_count:
        raise SystemExit(
            f"Incomplete page at {start}: expected {expected_count}, "
            f"received {len(vulnerabilities)}"
        )

    return data


def main(argv=None, *, client=None, sleep=time.sleep):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    parser.add_argument("--page-size", type=int, default=PAGE_SIZE)
    parser.add_argument("--delay", type=float, default=None)
    args = parser.parse_args(argv)

    if not 1 <= args.page_size <= 2000:
        parser.error("--page-size must be between 1 and 2000")
    if args.delay is not None and args.delay < 0:
        parser.error("--delay cannot be negative")

    out_dir = Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)

    api_key = os.getenv("RAVEN_NVD_API_KEY", "").strip()
    if len(api_key) >= 2 and api_key[0] == api_key[-1] and api_key[0] in ("'", '"'):
        api_key = api_key[1:-1]

    headers = {
        "User-Agent": "RAVEN-NVD-Bulk-Downloader/1.0",
        "Accept": "application/json",
    }
    if api_key:
        headers["apiKey"] = api_key

    delay = args.delay
    if delay is None:
        delay = 0.7 if api_key else 6.5

    owns_client = client is None
    if owns_client:
        client = httpx.Client(
            timeout=httpx.Timeout(60.0, connect=10.0),
            follow_redirects=True,
        )

    downloaded = 0

    try:
        start = 0
        total = None

        while total is None or start < total:
            path = page_path(out_dir, start)

            cached = read_page(
                path,
                start,
                args.page_size,
                expected_total=total,
            )

            if cached is not None:
                total = cached["totalResults"]
            else:
                if downloaded:
                    sleep(delay)

                data = download_page(
                    client,
                    start,
                    args.page_size,
                    headers,
                    expected_total=total,
                )
                total = data["totalResults"]
                write_page(path, data)
                downloaded += 1

            start += args.page_size

        print(
            f"NVD download complete: totalResults={total}, "
            f"new_pages_downloaded={downloaded}, output={out_dir}"
        )
        return 0

    finally:
        if owns_client:
            client.close()


if __name__ == "__main__":
    raise SystemExit(main())
