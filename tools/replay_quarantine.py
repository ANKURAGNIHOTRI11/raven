"""Re-publish quarantined active_content docs through the normalizer.
Runs inside the crawler container:  python - [--go] < tools/replay_quarantine.py
Default is a dry run; --go actually publishes."""
import asyncio, json, sys, collections
sys.path.insert(0, "/app")
from raven_common import metrics
metrics.serve = lambda *a, **k: None   # the running crawler already owns the metrics port
import main as cr
from raven_common import bus, db, storage, topics
from raven_common.models import RawDocument, SourceClass

GO = "--go" in sys.argv

async def run():
    async with db.conn() as c:
        ids = [r["doc_id"] for r in await c.fetch(
            "SELECT DISTINCT doc_id FROM quarantine "
            "WHERE reason='active_content' AND doc_id IS NOT NULL")]
        rds = await c.fetch(
            "SELECT doc_id, source_id, url, content_sha256, content_type, object_key "
            "FROM raw_documents WHERE doc_id = ANY($1::text[])", ids)
        srcs = {r["source_id"]: dict(r) for r in await c.fetch("SELECT * FROM sources")}

    print("quarantined docs: %d, with raw_documents row: %d" % (len(ids), len(rds)))
    by_obj = collections.defaultdict(list)
    for r in rds:
        by_obj[r["object_key"]].append(dict(r))

    todo, missing = [], []
    for key, group in by_obj.items():
        sid = group[0]["source_id"]
        src = srcs.get(sid)
        if not src:
            missing += [g["doc_id"] for g in group]; continue
        mode, parser = cr.PARSERS[src["parser"]]
        raw = await asyncio.to_thread(storage.get_raw, key)
        recs = parser(json.loads(raw) if mode == "json" else raw)
        index = {cr.doc_id_for(sid, rec): rec for rec in recs}
        for g in group:
            rec = index.get(g["doc_id"])
            if rec is None:
                missing.append(g["doc_id"]); continue
            todo.append(RawDocument(
                doc_id=g["doc_id"], source_id=sid,
                source_class=SourceClass(src["source_class"]),
                url=g["url"], content_sha256=g["content_sha256"],
                content_type=g["content_type"], object_key=key,
                payload=rec, trust=float(src["trust"])))
    by_src = collections.Counter(d.source_id for d in todo)
    print("reconstructed: %d %s   not reconstructable: %d" % (len(todo), dict(by_src), len(missing)))
    if not GO:
        print("dry run - nothing published. Re-run with --go."); return
    producer = await bus.Producer("replay").start()
    for d in todo:
        await producer.send(topics.RAW_DOCUMENTS, d, key=str((d.payload or {}).get("cve_id", d.doc_id)))
    if hasattr(producer, "stop"):
        await producer.stop()
    print("published %d documents" % len(todo))

asyncio.run(run())
