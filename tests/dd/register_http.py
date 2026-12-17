"""Register the closed HTTP owner in a disposable pinned DD source tree."""
from pathlib import Path
import shutil
import sys

from server_build import outbound
from stage import DD, ROOT


def replace(text, before, after):
    if text.count(before) != 1:
        raise ValueError("DD registration drift "+before)
    return text.replace(before, after)


def install(src):
    outbound(src)
    for name in ("dns_answer", "fixture_dns", "http_owner"):
        shutil.copyfile(ROOT/"integrations/dd"/(name+".goose"), src/(name+".goose"))
    # No executable fallback or unverified mode in this selector.
    api = src/"worker_http.goose"
    code = api.read_text()
    code = code[:code.index("fn legacy_send(")]+code[code.index("// Staged into DD"):]
    code = code[:code.index('    if mode[..] == "curl"')] + '''    if mode[..] != "goose-managed" { res.error.append("missing grant"); return false; }
    let advertise = true;
''' + code[code.index("    if !ddhost::trust"):]
    api.write_text(code)
    host = src/"worker_host.goose"
    code = host.read_text().split('    return ddtcp::exchange(')[0]
    host.write_text('import fixture_dns;\n'+code+'''    let deadline = min(expires,clock_ns()+budget*1000000);
    var ip: u8[4] = [0;4];
    if !route::resolve(c.cfg.server_name[..],c.port,option(2,65535),cancel,lease.watch_fd,deadline,ip,error) ||
       !route::permit(ip,port,lease.route) {
        https::stop(c,true);
        if error.len == 0 { error.append("address policy rejected"); }
        return false;
    }
    c.capture_head = true;
    return ddtcp::exchange_until(lease,body,c,out,ip,port,cancel,deadline,error);
}
var expires: i64 = 0;
''')
    # The managed adapter needs mode(), never the stock pipe protocol.
    fb = src/"fallback.goose"
    fb.write_text(fb.read_text().split("fn exact(")[0])

    platform = src/"platform/http.goose"
    original = platform.read_text()
    assert original == (DD/"http.goose").read_text()
    code = original[:original.index("extern fn transfer")]+'''import http_owner;
fn transfer(method: const u8[:], url: const u8[:], headers: const u8[:], body: const u8[:],
    timeout_ms: i64, max_redirects: i64, cancel_slot: i64) -> i64 {
    return ddhttp::perform(method,url,headers,body,timeout_ms,max_redirects,cancel_slot);
}
fn http_size(i: i64) -> i64 { return ddhttp::size(i); }
fn http_take(i: i64, dst: u8[:]) { ddhttp::take(i,dst); }

'''+original[original.index("fn take("):]
    platform.write_text(code)
    path = src/"dd_outbound.goose"
    code = path.read_text()
    assert code == (DD/"dd_outbound.goose").read_text()
    code = code[:code.index("extern fn http_authority")]+'''import http_owner;
import publication;
import worker_http;
import worker_host;
import linux.poll;
fn http_authority(url: const u8[:], dst: u8[:]) -> i64 { return outboundclient::authority(url,dst); }
fn http_cancel_set(slot: i64, value: i64) { ddhttp::cancel(slot,value); }
fn http_close() { ddhttp::close_worker(); }

'''+code[code.index("const OUTBOUND_LIMIT"):]
    # Keep an independent deadline in the scheduler's slot. A completed
    # worker result can sit in the return queue while the scheduler sleeps.
    code = replace(code, "struct TransferSlot {", "struct TransferSlot {\n    deadline: i64 = 0,")
    code = replace(code, "TransferSlot { realm, transfer_seq }",
                   "TransferSlot { deadline, realm, transfer_seq }")
    code = replace(code, "struct Transfer {", """struct Transfer {
    realm: i64 = 0,
    deadline: i64 = 0,
    head: publication::Head = publication::Head {},""")
    code = replace(code, "    if transfer_count >= OUTBOUND_LIMIT", """    if !ddhttp::armed || pay.len > 57344 || rules.len > 4096 ||
       linux::wait_one(ddhost::generation_watch(),linux::READ,0) != 0 { return 0; }
    if transfer_count >= OUTBOUND_LIMIT""")
    code = replace(code, "var task = Transfer { slot:", """let deadline = clock_ns()+ddhttp::budget_ms*1000000;
    var task = Transfer { realm:realm, deadline:deadline, head:ddhttp::head, slot:""")
    code = replace(code, "        transfer_one(task.slot, task.bytes[task.split..], task.bytes[..task.split], done.bytes);",
                   r'''        if ddhttp::enter(task.slot,task.realm,task.bytes[..task.split],task.head,task.deadline) {
            transfer_one(task.slot, task.bytes[task.split..], task.bytes[..task.split], done.bytes);
            ddhttp::leave();
        } else { done.bytes.append("{\"error\":\"missing policy assignment\"}"); }
        if done.bytes.len > RESULT_LIMIT { result_too_large(done.bytes); }''')
    at = code.index("    var rb64:")
    end = code.index("thread_fn transfer_worker", at)
    code = code[:at]+'''    finish_result(out,res.body[..]);
}

'''+(ROOT/"integrations/dd/result.goose").read_text()+"\n"+code[end:]
    path.write_text(code)
    # A result raced by cancellation is private until DD's real delivery.
    isolate = src/"dd_isolates.goose"
    code = isolate.read_text()
    assert code == (DD/"dd_isolates.goose").read_text()
    code = replace(code, "        let result, ok = qpoll<TransferResult>();",
                   "        var result, ok = qpoll<TransferResult>();")
    code = replace(code, "        let active = finish_transfer(result.slot);", r'''        if linux::wait_one(ddhost::cancel_fd(result.slot),linux::READ,0) != 0 ||
           linux::wait_one(ddhost::generation_watch(),linux::READ,0) != 0 {
            result.bytes.clear();
            result.bytes.append("{\"error\":\"cancelled\"}");
        } else if clock_ns() >= transfer_slots[result.slot].deadline {
            result.bytes.clear();
            result.bytes.append("{\"error\":\"timeout\"}");
        }
        let active = finish_transfer(result.slot);''')
    isolate.write_text("import worker_host;\nimport linux.poll;\n"+code)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    install(Path(sys.argv[1]))
