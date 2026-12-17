"""D33. Add fixture signals to the registered server without pruning any DD branches."""
import json
from pathlib import Path
import sys

from js_build import HERE, OBSERVER, hooks
from register_evp import bridge
from register_http import install, replace


def instrument(src):
    install(src)
    bridge(src)
    hooks(src)
    js = src/"dd_web_runtime.js"
    js.write_text(replace(js.read_text(),"\n})();\n", """
  hooks.__realm = async (id,path) => {
    const request = {url:"https://worker.test/"+path,method:"GET",headers:[]};
    const raw = await hooks.__dd_service(JSON.stringify(request),0);
    const response = JSON.parse(raw);
    bridge(90,JSON.stringify({id,response}),"","","");
  };
})();
"""))
    worker = src/"dd_worker.goose"
    field = "    let field1 = msg.data[..msg.first];"
    # Observe denials as well as successful results. A silent observer
    # cannot establish that the superseded JS promise was rejected.
    observer = replace(OBSERVER, "        if !js_stopping", r'''        if js_slots[msg.slot].retiring {
            assert((review_rejected == 0 && field1[..] == "{\"id\":92,\"response\":{\"error\":\"OperationError: HMAC sign failed\"}}") ||
                   (review_rejected == 1 && field1[..] == "{\"id\":93,\"response\":{\"error\":\"OperationError: HMAC sign failed\"}}"));
            review_rejected += 1;
            return;
        }
        if !js_stopping''')
    worker.write_text("import linux.poll;\nimport worker_host;\n"+replace(
        worker.read_text(),field,field+"\n"+observer)+"\nvar review_rejected: i64 = 0;\n")
    entry = replace((HERE/"js_fetch.goose").read_text(),"fn main()","fn review_fixture()")
    realms = replace((HERE/"realms.goose").read_text(),"__MODULE__",
                     json.dumps((HERE/"realm_worker.mjs").read_text()))
    (src/"dd_review.goose").write_text(entry+"\n"+realms)
    server = src/"dd_server.goose"
    server.write_text("import dd_review;\n"+replace(server.read_text(),"fn main() {",'''fn main() {
    if arg_count() == 26 {
        var marker: u8[>..] = [];
        arg(8,marker);
        if marker[..] == "dd-realms-v1" { review_realms(); return; }
        assert(marker[..] == "dd-review-v1");
        review_fixture();
        return;
    }'''))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    instrument(Path(sys.argv[1]))
