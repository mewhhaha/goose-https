"""Bind DD's typed imports only in a verified, disposable source tree."""
from hashlib import sha256
import re
import shutil

from register_http import replace
from stage import ROOT


def install(src):
    path = src/"platform/crypto.goose"
    assert sha256(path.read_bytes()).hexdigest() == "d403601d984d69c83f9cdedea72882f87a96205907691be592a55fd01580c44d"
    code = path.read_text()
    shutil.copyfile(ROOT/"integrations/dd/evp.goose",src/"dd_evp.goose")
    code = "namespace webcrypto;\nimport dd_evp;\nimport std;\nimport binary;\n\n" + code[code.index("fn take("):]
    for name in ("digest","hmac","gcm","pbkdf2","hkdf"):
        code,n = re.subn(r"return "+name+r"\(", "return ddevp::"+name+"(",code)
        assert n == 1
    code = replace(code,"fn run(", "fn decode_operation(")
    code = replace(code,"size > 1048576","size > ddevp::MAX_DERIVED")
    code = replace(code,"if size < 0", "if size < 0 || size > ddevp::MAX_FRAME")
    path.write_text(code + """
// Synchronous one-shot primitives have no interruption hook. Admit bounded
// calls only. Retire stale or failed output before it becomes observable.
fn run(op: i64, data: const u8[:], out: u8[>..]&, watch: i64, deadline: i64) -> bool {
    ddevp::discard(out);
    if data.len > ddevp::MAX_FRAME || !ddevp::allowed(watch,deadline) { return false; }
    if !decode_operation(op,data,out) || !ddevp::allowed(watch,deadline) {
        ddevp::discard(out);
        return false;
    }
    return true;
}
""")


def bridge(src):
    install(src)
    # Check the original JS numbers before DD narrows them to u32 fields.
    # Read iterations once, so an accessor cannot change it after validation.
    runtime = src/"dd_web_runtime.js"
    js = replace(runtime.read_text(),"    const outLen = length >> 3;", """    if (length !== (length >>> 0) || length < 8 || length > 16320*8 || length % 8 !== 0)
      throw new DOMException("Invalid derived length", "OperationError");
    const outLen = length >> 3;""")
    js = replace(js,'    if (name === "PBKDF2") {','''    if (name === "PBKDF2") {
      const rounds = algorithm.iterations;
      if (rounds !== (rounds >>> 0) || rounds < 1 || rounds > 16384)
        throw new DOMException("Invalid iterations", "OperationError");''')
    js = replace(js,"u32le(algorithm.iterations >>> 0)", "u32le(rounds)")
    js = replace(js,"  const subtle = {", """  function cryptoFrame(data) {
    if (data.byteLength > 65536) throw new DOMException("Crypto input too large", "OperationError");
    return bytesToBase64(data);
  }
  const subtle = {""")
    js,n = re.subn(r"(bridge\(13, (?:id|[5-9]), )bytesToBase64", r"\1cryptoFrame",js)
    assert n == 6
    runtime.write_text(js)
    # Only the trusted scheduler can select the inherited generation watch.
    path = src/"dd_isolates.goose"
    code = replace(path.read_text(), "thread_fn js_thread(slot: i64, dev: bool, limit: i64) {", """var js_crypto_watch: i64 = -1;
var js_crypto_until: i64 = 0;
var js_crypto_left: i64 = 0;

thread_fn js_thread(slot: i64, dev: bool, limit: i64, watch: i64, realm: i64, instance: i64) {
    js_crypto_realm = realm;
    js_crypto_instance = instance;
    js_crypto_watch = watch;""")
    code = replace(code,"        begin_turn(vm, 1);","""        begin_turn(vm, 1);
        js_crypto_until = clock_ns()+1000000000;
        js_crypto_left = 32;""")
    code = replace(code,"thread_spawn(js_thread, slot, g_rt.dev_mode, js_limit)",
                   "thread_spawn(js_thread, slot, g_rt.dev_mode, js_limit, crypto_watch(), w.realm, js_instance)")
    # Keep this helper in the shared scheduler prefix selected for JS tests.
    code = replace(code,"import worker_host;","""import worker_host;
import http_owner;""")
    code = replace(code,"var js_crypto_watch:","""fn crypto_watch() -> i64 {
    if !ddhttp::armed { return -1; }
    return ddhost::generation_watch();
}

var js_crypto_watch:""")
    owner = (ROOT/"integrations/dd/crypto_owner.goose").read_text()
    path.write_text(replace(code, "var js_crypto_watch:", owner+"\nvar js_crypto_watch:"))
    path = src/"dd_worker.goose"
    code = replace(path.read_text(),"import platform.crypto;", "import platform.crypto;\nimport dd_evp;")
    code = replace(code,"    let op = msg.op;", """    let op = msg.op;
    if op == JS_CRYPTO_OWNER {
        if crypto_current(msg.slot,msg.num,msg.id) { reply.kind = VK_BOOL; reply.id = 1; }
        return;
    }""")
    start = code.index("    if op == 13 {")
    end = code.index("    if op == 14 {",start)
    code = code[:start]+"""    if op == JS_CRYPTO_OWNER { return v_null(), true; }
    if op == 13 {
        if a1.k != VK_NUM || a2.k != VK_STR || str_len(es,a2.r) > 87384 ||
           js_crypto_left <= 0 || !ddevp::allowed(js_crypto_watch,js_crypto_until) {
            return v_null(), true;
        }
        js_crypto_left -= 1;
        if !(a1.n >= 1.0 && a1.n <= 9.0) { return v_null(), true; }
        let sub = a1.n as! i64;
        if (sub as! f64) != a1.n { return v_null(), true; }
        var pb64: u8[>..] = [];
        js_val_to_utf8(es,a2,pb64);
        var payload: u8[>..] = [];
        let decoded = pb64.len <= 87384 && base64::decode(payload,pb64[..]);
        ddevp::discard(pb64);
        var raw_out: u8[>..] = [];
        let ok = decoded && crypto_confirm() && webcrypto::run(sub,payload[..],raw_out,js_crypto_watch,js_crypto_until);
        ddevp::discard(payload);
        if !ok { return v_null(), true; }
        var b64: u8[>..] = [];
        base64::encode(b64,raw_out[..]);
        ddevp::discard(raw_out);
        if !crypto_confirm() || !ddevp::allowed(js_crypto_watch,js_crypto_until) {
            ddevp::discard(b64);
            return v_null(), true;
        }
        let result = v_str(str_new(es,b64[..]));
        ddevp::discard(b64);
        return result,true;
    }
"""+code[end:]
    path.write_text(code)


if __name__ == "__main__":
    from pathlib import Path
    import sys
    from register_http import install as http
    if not __debug__:
        raise SystemExit("assertions required")
    tree = Path(sys.argv[1])
    http(tree)
    bridge(tree)
