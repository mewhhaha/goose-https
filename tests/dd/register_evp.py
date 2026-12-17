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
