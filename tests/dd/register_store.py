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
        if marker[..] == "dd-prepared-v1" { ddhttp::publication_cut = 1; }
        else if marker[..] == "dd-selected-v1" { ddhttp::publication_cut = 2; }
        else { assert(marker[..] == "dd-store-v1"); }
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
    # A control request may outlive the watch while blocked in storage.
    # Do not process another pipelined request or ready socket in that turn.
    code = replace(code,"        var repeated = false;", """        if ddhttp::persistent && !ddhttp::current() { break; }
        var repeated = false;""")
    code = replace(code,"        for i in poll.handles.len {", """        for i in poll.handles.len {
            if ddhttp::persistent && !ddhttp::current() { break; }""")
    code = replace(code,"        pump_js_http();\n        pump_fetches();\n        pump_drain();",
                   """        if ddhttp::persistent && !ddhttp::current() { break; }
        pump_js_http();
        pump_fetches();
        pump_drain();""")
    server.write_text("import http_owner;\nimport binary;\nimport worker_host;\nimport linux.poll;\n"+code)
    owner = src/"http_owner.goose"
    code = owner.read_text()
    assert code.count("arg_count() != 26") == 2
    code = code.replace("arg_count() != 26","arg_count() != (if persistent { 36 } else { 26 })")
    owner.write_text(code+"\nvar publication_cut: i64 = 0;\n")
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
    # The fault selector is supplied by the disposable launcher only.
    # Both cuts are after successful JS initialization. Only the latter
    # has changed the active SQL pointer. Never compensate by rolling back.
    code = replace(code,"fn rt_deploy(",r"""fn publication_allowed(candidate: WorkerEntry, phase: i64, err: u8[>..]&) -> bool {
    if !ddhttp::persistent { return true; }
    if ddhttp::publication_cut == phase {
        var event: u8[>..] = [];
        event.append(if phase == 1 { "prepared " } else { "selected " });
        event.append(g_rt.str_buf[candidate.name_off..candidate.name_off+candidate.name_len]);
        event.push(' ');
        event.append(g_rt.str_buf[candidate.dep_off..candidate.dep_off+candidate.dep_len]);
        event.push('\n');
        write_stdout(event[..]); flush_stdout();
        // No continue command. Wait for authority loss or external process
        // termination. A test timeout must fail, never publish the candidate.
        assert(linux::wait_one(ddhost::generation_watch(),linux::READ,10000) > 0);
    }
    if ddhttp::current() { return true; }
    retire_worker(candidate);
    if ddhttp::publication_cut == phase { write_stdout("withheld\n"); flush_stdout(); }
    if phase == 1 { err.append("deployment authority withdrawn before selection"); }
    else { err.append("deployment selected but unpublished, reconcile before retry"); }
    return false;
}

fn rt_deploy(""")
    # ERR_STORAGE_UNAVAILABLE advertises retryable=true. A committed
    # selection must instead require reconciliation even on a lost reply.
    for marker in ("    if !ctrl_save_deployment(", "    let rc = ctrl_rollback("):
        code = replace(code,marker,
                       "    if !publication_allowed(candidate,1,err_out) { return ERR_CONFLICT; }\n"+marker)
    publish = "    rt_publish_worker(name, candidate);"
    assert code.count(publish) == 2
    code = code.replace(publish,
                        "    if !publication_allowed(candidate,2,err_out) { return ERR_CONFLICT; }\n"+publish)
    worker.write_text("import linux.poll;\nimport http_owner;\nimport worker_host;\nimport fixture_dns;\nimport publication;\n"+code)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    install(Path(sys.argv[1]))
