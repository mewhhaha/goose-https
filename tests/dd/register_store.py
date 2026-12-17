"""Test-only launch wiring for the L59 persistent DD entry."""
from pathlib import Path
import sys

from register_http import replace


def install(src):
    # The launcher supplies the D33 descriptors followed by DD's ordinary
    # five flag/value pairs. DD alone parses the listener and admin flags.
    server = src/"dd_server.goose"
    code = replace(server.read_text(),"    let argc = arg_count();\n    var i: i64 = 1;",
                   "    let argc = arg_count();\n    var i: i64 = if ddhttp::persistent { 26 } else { 1 };")
    code = replace(code,"    process::install_signals();", """    if arg_count() == 36 {
        var marker: u8[>..] = [];
        arg(8,marker);
        assert(marker[..] == "dd-store-v1");
        ddhttp::persistent = true;
        var grant: u8[>..] = [];
        assert(read_stdin(grant,40) && grant.len == 40);
        let epoch, valid = binary::read_i64le(grant[..],0);
        assert(valid && ddhttp::configure(epoch,grant[8..]));
    }
    process::install_signals();""")
    code = replace(code,"        let n = tcp::wait(poll, wait_ms);", """        if ddhttp::persistent { tcp::watch(poll, ddhost::generation_watch(), false); }
        let n = tcp::wait(poll, wait_ms);
        if ddhttp::persistent && linux::wait_one(ddhost::generation_watch(),linux::READ,0) != 0 { break; }""")
    server.write_text("import http_owner;\nimport binary;\nimport worker_host;\nimport linux.poll;\n"+code)
    owner = src/"http_owner.goose"
    code = owner.read_text()
    assert code.count("arg_count() != 26") == 2
    code = code.replace("arg_count() != 26","arg_count() != (if persistent { 36 } else { 26 })")
    owner.write_text(code+"\nvar persistent: bool = false;\n")
    host = src/"worker_host.goose"
    code = replace(host.read_text(),"assert(arg_count() == 26);","assert(arg_count() == 26 || arg_count() == 36);")
    host.write_text(replace(code,"arg_count() == 25 || arg_count() == 26",
                            "arg_count() == 25 || arg_count() == 26 || arg_count() == 36"))
    # All forked lanes relinquish the parent's socket copies using L59's
    # registry. Per-request transfers retain DD's instance for return and
    # cancellation. Only the permanent fixture worker maps to policy 7.
    isolates = src/"dd_isolates.goose"
    isolates.write_text(replace(isolates.read_text(),"    js_self = slot;",
                                "    tcp::detach_server_sockets();\n    js_self = slot;"))
    outbound = src/"dd_outbound.goose"
    code = replace(outbound.read_text(),"thread_fn transfer_worker() {",
                   "thread_fn transfer_worker() {\n    tcp::detach_server_sockets();")
    code = replace(code,"fn submit_transfer(realm: i64,", "fn submit_transfer(realm: i64, policy: i64,")
    code = replace(code,"var task = Transfer { realm:realm,", "var task = Transfer { realm:policy,")
    outbound.write_text("import platform.tcp;\n"+code)
    worker = src/"dd_worker.goose"
    code = replace(worker.read_text(),"        let ticket = submit_transfer(lane.instance,", """        var policy = lane.instance;
        if ddhttp::persistent {
            let idx = rt_find_worker("fixture");
            if idx < 0 || g_rt.workers[idx].temporary || g_rt.workers[idx].realm != lane.realm ||
               !crypto_current(msg.slot,lane.realm,lane.instance) {
                reply.kind = VK_NUM; reply.id = 0; return;
            }
            policy = 7;
        }
        let ticket = submit_transfer(lane.instance, policy,""")
    code = replace(code,"    retire_worker(prev);", """    if ddhttp::persistent {
        let old = js_find(prev.realm);
        if old >= 0 {
            for job in transfer_slots {
                if job.id != 0 { cancel_transfer(js_slots[old].instance,job.id); }
            }
            js_abort(old,"deployment replaced");
        }
    }
    retire_worker(prev);""")
    worker.write_text("import http_owner;\n"+code)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    install(Path(sys.argv[1]))
