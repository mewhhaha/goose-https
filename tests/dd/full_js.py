"""D33. Add fixture signals to the registered server without pruning any DD branches."""
from pathlib import Path
import sys

from js_build import HERE, OBSERVER, hooks
from register_evp import bridge
from register_http import install, replace


def instrument(src):
    install(src)
    bridge(src)
    hooks(src)
    worker = src/"dd_worker.goose"
    field = "    let field1 = msg.data[..msg.first];"
    worker.write_text("import linux.poll;\nimport worker_host;\n"+replace(
        worker.read_text(),field,field+"\n"+OBSERVER))
    entry = replace((HERE/"js_fetch.goose").read_text(),"fn main()","fn review_fixture()")
    (src/"dd_review.goose").write_text(entry)
    server = src/"dd_server.goose"
    server.write_text("import dd_review;\n"+replace(server.read_text(),"fn main() {",'''fn main() {
    if arg_count() == 26 {
        var marker: u8[>..] = [];
        arg(8,marker);
        assert(marker[..] == "dd-review-v1");
        review_fixture();
        return;
    }'''))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    instrument(Path(sys.argv[1]))
