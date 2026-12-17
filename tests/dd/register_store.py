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
        if ddhttp::persistent && !ddhttp::current() { break; }""")
    server.write_text("import http_owner;\nimport binary;\nimport worker_host;\nimport linux.poll;\n"+code)
    owner = src/"http_owner.goose"
    code = owner.read_text()
    assert code.count("arg_count() != 26") == 2
    code = code.replace("arg_count() != 26","arg_count() != (if persistent { 36 } else { 26 })")
    owner.write_text(code)
    host = src/"worker_host.goose"
    code = replace(host.read_text(),"assert(arg_count() == 26);","assert(arg_count() == 26 || arg_count() == 36);")
    host.write_text(replace(code,"arg_count() == 25 || arg_count() == 26",
                            "arg_count() == 25 || arg_count() == 26 || arg_count() == 36"))
    # All forked lanes relinquish the parent's socket copies using L59's
    # registry. Per-request transfers retain DD's instance for return and
    # cancellation. The transfer receives its signed policy separately.
    isolates = src/"dd_isolates.goose"
    code = replace(isolates.read_text(),"if linux::wait_one(ddhost::cancel_fd(result.slot)",
                   "if (ddhttp::persistent && !ddhttp::current()) || linux::wait_one(ddhost::cancel_fd(result.slot)")
    isolates.write_text(replace(code,"    js_self = slot;",
                                "    tcp::detach_server_sockets();\n    js_self = slot;"))
    outbound = src/"dd_outbound.goose"
    code = replace(outbound.read_text(),"thread_fn transfer_worker() {",
                   "thread_fn transfer_worker() {\n    tcp::detach_server_sockets();")
    code = replace(code,"fn submit_transfer(realm: i64,", "fn submit_transfer(realm: i64, policy: i64,")
    code = replace(code,"var task = Transfer { realm:realm,", "var task = Transfer { realm:policy,")
    # Observe a successful submission on this disposable server only. No
    # release material, JS data or network contents enter the observation.
    code = replace(code,"    transfer_count += 1;",r"""    transfer_count += 1;
    if ddhttp::persistent {
        var audit: u8[>..] = [];
        for n in [task.head.epoch, task.realm, realm, transfer_count, transfer_seq] {
            format_int(audit,n); audit.push(' ');
        }
        audit.push('\n'); write_stdout(audit[..]); flush_stdout();
    }""")
    outbound.write_text("import platform.tcp;\n"+code)
    worker = src/"dd_worker.goose"
    code = replace(worker.read_text(),"struct WorkerEntry {","struct WorkerEntry {\n    policy: i64 = 0,")
    code = replace(code,"    var scriptw_id: i64 = 0;", """    var signed_policy: i64 = 0;
    if ddhttp::persistent {
        if !ddhttp::current() || temporary || scriptw || is_wasm || assets_json != "[]" ||
           server_modules_json != "[]" || asset_headers.len != 0 || rules[..] != route::RULES {
            err_out.append("unsupported managed deployment"); return false;
        }
        signed_policy = publication::deployment_policy(ddhost::verified,name,rules[..],source,config_json);
        if signed_policy <= 0 { err_out.append("unassigned deployment"); return false; }
    }
    var scriptw_id: i64 = 0;""")
    code = replace(code,"    candidate = WorkerEntry {","    candidate = WorkerEntry {\n        policy: signed_policy,")
    loaded = "    if realm > 0 && js_load(candidate, err_out) < 0 { return false; }"
    code = replace(code,loaded,loaded+"""
    if ddhttp::persistent && !ddhttp::current() {
        retire_worker(candidate);
        err_out.append("withdrawn deployment"); return false;
    }""")
    code = replace(code,"fn rt_prepare_worker(", """fn current_assignment(slot: i64, realm: i64, instance: i64) -> i64 {
    if !crypto_current(slot,realm,instance) { return 0; }
    if !ddhttp::persistent { return instance; }
    if !ddhttp::current() { return 0; }
    let lane = js_slots[slot];
    let idx = rt_find_worker(g_rt.str_buf[lane.name_off..lane.name_off+lane.name_len]);
    if idx < 0 || g_rt.workers[idx].realm != realm || g_rt.workers[idx].temporary ||
       g_rt.workers[idx].generation <= 0 { return 0; }
    return g_rt.workers[idx].policy;
}

fn rt_prepare_worker(""")
    code = replace(code,"if crypto_current(msg.slot,msg.num,msg.id) {",
                   "if current_assignment(msg.slot,msg.num,msg.id) > 0 {")
    code = replace(code,"        let ticket = submit_transfer(lane.instance,", """        let policy = current_assignment(msg.slot,lane.realm,lane.instance);
        if policy <= 0 { reply.kind = VK_NUM; reply.id = 0; return; }
        let ticket = submit_transfer(lane.instance, policy,""")
    code = replace(code,"fn retire_worker(w: WorkerEntry) {", """fn retire_worker(w: WorkerEntry) {
    if ddhttp::persistent {
        let old = js_find(w.realm);
        if old >= 0 {
            for job in transfer_slots {
                if job.id != 0 { cancel_transfer(js_slots[old].instance,job.id); }
            }
            js_abort(old,"deployment replaced");
        }
    }""")
    worker.write_text("import http_owner;\nimport worker_host;\nimport fixture_dns;\nimport publication;\n"+code)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    install(Path(sys.argv[1]))
