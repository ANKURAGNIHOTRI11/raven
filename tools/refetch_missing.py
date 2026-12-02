"""Re-fetch still-missing quarantined CVEs by id and publish them.
Run inside the crawler container:  python - [--go] < tools/refetch_missing.py"""
import asyncio, json, sys, collections
sys.path.insert(0, "/app")
from raven_common import metrics
metrics.serve = lambda *a, **k: None      # the running crawler owns the metrics port
import httpx
import main as cr
from raven_common import bus, db, storage, topics
from raven_common.models import RawDocument, SourceClass

GO = "--go" in sys.argv
SQL = """
WITH q AS (SELECT DISTINCT source_id,
       substring(raw_excerpt from '"cve_id":"([^"]+)"') AS cve
     FROM quarantine WHERE reason='active_content')
SELECT source_id, cve FROM q
WHERE cve IS NOT NULL AND source_id IN ('ghsa','nvd')
  AND NOT EXISTS (SELECT 1 FROM vulnerabilities v
       WHERE v.cve_id=q.cve AND NULLIF(btrim(v.description),'') IS NOT NULL)
ORDER BY 1,2"""

async def run():
    async with db.conn() as c:
        pairs = [(r["source_id"], r["cve"]) for r in await c.fetch(SQL)]
        srcs = {r["source_id"]: dict(r) for r in
                await c.fetch("SELECT * FROM sources WHERE source_id IN ('ghsa','nvd')")}
    print("still-missing CVEs:", dict(collections.Counter(s for s, _ in pairs)))

    found, failed, empty = [], [], []
    async with httpx.AsyncClient() as client:
        for sid, cve in pairs:
            src = srcs[sid]
            url, _, headers = cr.build_request(src)
            params = {"cveId": cve} if sid == "nvd" else {"cve_id": cve, "per_page": 100}
            try:
                raw = await cr._get_with_retry(client, url, params, headers)
                _mode, parser = cr.PARSERS[src["parser"]]
                recs = [r for r in parser(json.loads(raw)) if r.get("cve_id") == cve]
            except Exception as exc:
                failed.append((sid, cve, repr(exc)[:100])); continue
            if recs:
                found.append((src, raw, recs))
            else:
                empty.append((sid, cve))
            await asyncio.sleep(0.8 if "apiKey" in headers else (6.5 if sid == "nvd" else 0.3))

    n = sum(len(f[2]) for f in found)
    print("fetched OK: %d CVEs (%d records)   upstream returned nothing: %d   errors: %d"
          % (len(found), n, len(empty), len(failed)))
    for f in failed[:5]: print("  error:", f)
    for e in empty[:5]:  print("  empty:", e)
    if not GO:
        print("dry run - nothing published. Re-run with --go."); return

    producer = await bus.Producer("refetch").start()
    sent = 0
    for src, raw, recs in found:
        object_key, digest = await asyncio.to_thread(
            storage.put_raw, src["source_id"], raw, "application/json")
        for rec in recs:
            doc = RawDocument(
                doc_id=cr.doc_id_for(src["source_id"], rec), source_id=src["source_id"],
                source_class=SourceClass(src["source_class"]), url=src["url"],
                content_sha256=digest, content_type="application/json",
                object_key=object_key, payload=rec, trust=float(src["trust"]))
            async with db.conn() as c:
                await c.execute(
                    "INSERT INTO raw_documents (doc_id, source_id, url, content_sha256, "
                    "content_type, object_key) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
                    doc.doc_id, doc.source_id, doc.url, doc.content_sha256,
                    doc.content_type, doc.object_key)
            await producer.send(topics.RAW_DOCUMENTS, doc, key=str(rec.get("cve_id", doc.doc_id)))
            sent += 1
    if hasattr(producer, "stop"):
        await producer.stop()
    print("published %d documents" % sent)

asyncio.run(run())
