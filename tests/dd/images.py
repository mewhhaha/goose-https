"""Produce independent DD Online Backups under the Debian SQLite oracle."""
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import sys

if not __debug__:
    raise SystemExit("Tests require assertions")
src, target = map(Path, sys.argv[1:3])
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "vendor/server/linux/integration"))
import test_event

SOURCE = "2024-08-13 09:16:08 c9c2ab54ba1f5f46360f1b4f35d849cd3f080e6fc2b6c60e91b16c63f69aalt1"
with closing(sqlite3.connect(":memory:")) as db:
    assert db.execute("select sqlite_source_id()").fetchone() == (SOURCE,)
    if len(sys.argv) == 4 and sys.argv[3] != "--isolation":
        from test_handoff import snapshots
        for path, expected in snapshots(src, Path(sys.argv[3]).resolve()):
            (target / expected.decode()).write_bytes(path.read_bytes())
        print("ok stock DD deploy, active backup, admin rollback backup")
    else:
        sql = (src / "dd_storage.goose").read_text()

        def query(prefix):
            return next(s for s in re.findall('"([^"\\n]*)"', sql) if s.startswith(prefix))

        for table in ("deployments", "active_deployments"):
            db.execute(query("CREATE TABLE IF NOT EXISTS "+table+" ("))
        source = test_event.javascript(src.parent).decode()
        insert = query("INSERT INTO deployments (")
        activate = query("INSERT INTO active_deployments (")
        lookup = query("SELECT a.worker_name, d.deployment_id,")
        if sys.argv[3:] == ["--isolation"]:
            source = source.replace("export default", "let turns = 0; export default")
            source = source.replace("async fetch(req) {",
                                    'async fetch(req) { if (++turns !== 1) throw new Error("dirty heap");')
            for i, name in enumerate(("fixture", "other")):
                cfg = '{"runtime":"scriptw","public":true,"bindings":[]}'
                db.execute(insert, (name, name, source.replace("fallback", name), cfg, "[]", "[]", None, i, 0, None))
                db.execute(activate, (name, name, i))
            db.commit()
            with closing(sqlite3.connect(target/"control.db")) as image:
                db.backup(image)
            sys.exit(0)
        for i, version in enumerate(("first-version", "second-version", "hidden")):
            public = version != "hidden"
            cfg = json.dumps(dict(runtime="scriptw", public=public, bindings=[]), separators=(",", ":"))
            db.execute(insert, (version, "fixture" if public else "internal", source.replace("fallback", version),
                                cfg, "[]", "[]", None, i, 0, None))
        db.execute(activate, ("internal", "hidden", 1))
        for index, name in enumerate(("second-version", "first-version"), start=2):
            db.execute(activate, ("fixture", name, index))
            db.commit()
            assert {r[0]: r[1] for r in db.execute(lookup)} == {"fixture": name, "internal": "hidden"}
            with closing(sqlite3.connect(target / name)) as image:
                db.backup(image)
                assert image.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        print("ok independent SQLite backups from pinned DD schema and Scriptw sources")
