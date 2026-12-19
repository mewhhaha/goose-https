"""Select DD's real JS runtime, fetch bridge and worker queues and WebCrypto."""
from pathlib import Path
import shutil
import tempfile

from register_http import install, replace
import register_evp
from server_build import BUILD, VENDOR, compile_server, packages

HERE = Path(__file__).parent


OBSERVER = """    if op == 90 {
        if !js_stopping && linux::wait_one(ddhost::generation_watch(),linux::READ,0) == 0 {
            write_stdout(field1); write_stdout("\\n"); flush_stdout();
        }
        return;
    }
    if js_stopping { return; }
"""


def hooks(src):
    js = src/"dd_web_runtime.js"
    js.write_text(replace(js.read_text(),"\n})();\n","\n"+(HERE/"js_fetch.js").read_text()+(HERE/"js_evp.js").read_text()+"})();\n"))


def select(src):
    install(src)
    register_evp.bridge(src)
    hooks(src)
    path = src/"dd_worker.goose"
    s = path.read_text()
    def part(begin, end):
        start = s.index(begin)
        return s[start:s.index(end,start)]

    wasm = (src/"dd_wasm.goose").read_text()
    code = (part("import std;", "import dd_common;") + """
import platform.crypto;
import dd_evp;
import dd_isolates;
import dd_outbound;
import wtime.decode.reader;
import linux.poll;
import worker_host;
root struct TestRuntime { str_buf: u8[>..] = [] }
var g_rt = TestRuntime {};
""" + "\n".join(line for line in wasm.splitlines() if line.startswith(("const URL_JS:", "const STRUCTURED_JS:", "const READABLE_JS:")))
          + "\n" + part("const WEB_RUNTIME_JS:", "struct WorkerEntry")
          + part("fn host_leaf(", "fn rt_push_str(")
          + part("fn host_init(", "fn rt_schedule_expiry(")
          + part("recursive fn native_host(", "    if op == 14 {")
          + """    if op != 19 && op != 11 && op != 29 && op != 90 { return v_undef(), false; }
""" + part("    if op == 19 {\n        let realm = realm_now", "    let field2 = msg.data[msg.first..msg.second];")
          + OBSERVER + part("    if op == 29 {", "    if op == 12 {") + "    assert(false);\n}\n"
          + part("fn js_init_heap(", "fn retire_worker(")
          + part("fn check_turn(", "fn rt_prepare_worker("))
    path.write_text(code)
    path = src/"dd_isolates.goose"
    s = path.read_text()
    code = (part("import worker_host;", "fn js_pool_init()")
            + part("fn js_post(", "fn js_room(")
            + part("fn js_deliver(", "fn js_service_start(")
            + part("fn js_pump()", "        if msg.op == JS_HEAP_FULL")
            + "        assert(msg.op == 0);\n    }\n"
            + part("    while transfer_count > 0 {\n        var result", "    let now = clock_ns();")
            + "}\n")
    path.write_text(code.replace("import dd_wakes;","").replace("import platform.tcp;",""))
    shutil.copyfile(HERE/"js_fetch.goose",src/"js_fetch.goose")


def build(profile, *, public_verify=False):
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        _, _, event = packages(work)
        import full_dd
        src = full_dd.sources(work)
        event.dd.install_completion(src)
        (src/"linux").symlink_to(VENDOR/"goose-linux/linux")
        (src/"codecs").symlink_to(VENDOR/"goose-codecs/codecs")
        select(src)
        if public_verify:
            # Only replace public P-256 verification inside the staged JS
            # fetch executable. Keep signing, WebCrypto and trust policy intact.
            import verify_provider
            if any(src.glob("pv_*.goose")):
                raise ValueError("unexpected public verifier module in DD sources")
            verify_provider.select(src)
        name = "js-fetch-public" if public_verify else "js-fetch"
        return compile_server(profile,src/"js_fetch.goose",name)


if __name__ == "__main__":
    import sys
    build(sys.argv[1])
