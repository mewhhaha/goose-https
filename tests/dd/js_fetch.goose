// Trusted fixture control. One JS isolate, four actual DD transfer workers.
import std;
import os;
import binary;
import dd_worker;
import dd_isolates;
import dd_outbound;
import es_core;
import linux.poll;
import linux.completion;
import http_owner;
import worker_host;
import fixture_dns;
import dns_answer;

// Pure parser only. These documentation addresses must never reach connect.
fn review_addresses() {
    let id: u8[2] = [20,55];
    let pins: u8[8] = [192,0,2,10,192,0,2,11];
    let alternate: u8[8] = [192,0,2,11,192,0,2,10];
    var wire: u8[>..] = [];
    wire.append(id);
    wire.append("\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00");
    wire.append(route::QUESTION);
    for i in 2 {
        wire.append("\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04");
        wire.append(pins[i*4..i*4+4]);
    }
    var out: u8[4] = [0;4];
    assert(dnsanswer::select_a(wire[..],id,route::QUESTION,alternate,out));
    assert(out[..] == alternate[..4] && !route::permit(out,8443,8443));
    assert(dnsanswer::select_a(wire[..],id,route::QUESTION,pins,out));
    assert(out[..] == pins[..4] && !route::permit(out,8443,8443));
    for n in wire.len {
        assert(!dnsanswer::select_a(wire[..n],id,route::QUESTION,alternate,out));
    }
    assert(!dnsanswer::select_a(wire[..],id,route::QUESTION,pins[..4],out));
    assert(!dnsanswer::select_a(wire[..],id,route::QUESTION,pins[..3],out));
    assert(!dnsanswer::select_a(wire[..],id,route::QUESTION,pins[..0],out));
    assert(out[..] == pins[..4]);
}

fn main() {
    var grant: u8[>..] = [];
    assert(read_stdin(grant,40) && grant.len == 40);
    let epoch, valid = binary::read_i64le(grant[..],0);
    assert(valid && ddhttp::configure(epoch,grant[8..]));
    review_addresses();
    let fd = completion::descriptor();
    assert(fd >= 3);
    // Exercise the physical route gate independently of DNS rejection.
    let drift: u8[4] = [127,0,0,2];
    let ip: u8[4] = [127,0,0,1];
    assert(route::permit(ip,8443,8443));
    assert(!route::permit(drift,8443,8443) && !route::permit(ip,8444,8443));
    assert(!route::permit(ip,0,0) && !route::permit(ip,65536,65536));
    g_rt.str_buf.append(route::RULES);
    js_slots.push(JsSlot { realm:7, instance:7, rules_len:route::RULES.len, .. });
    js_slots[0].thread = thread_spawn(js_thread,0,false,js_limit,crypto_watch(),7,7);
    assert(crypto_current(0,7,7));
    assert(!crypto_current(-1,7,7) && !crypto_current(1,7,7));
    assert(!crypto_current(0,8,7) && !crypto_current(0,7,8));
    js_slots[0].retiring = true;
    assert(!crypto_current(0,7,7));
    js_slots[0].retiring = false;
    let watch_fd = ddhost::generation_watch();
    var set = linux::PollSet {};
    assert(linux::watch(set,fd,linux::READ) == 0);
    assert(linux::watch(set,0,linux::READ) == 1);
    assert(linux::watch(set,watch_fd,linux::READ) == 2);
    write_stdout("ready\n"); flush_stdout();
    loop {
        let n = linux::wait(set,30000);
        if n == linux::INTR { continue; }
        if n <= 0 || linux::ready(set,2) != 0 { break; }
        if linux::ready(set,1) != 0 {
            var cmd: u8[>..] = [];
            if !read_stdin(cmd,2) || cmd.len != 2 { break; }
            if cmd[0] == 'q' { break; }
            if cmd[0] == 's' {
                var info: u8[>..] = [];
                format(info,"[",transfer_seq,",",transfer_count,",",js_slots[0].pins,",",js_slots[0].queued,"]\n");
                write_stdout(info[..]); flush_stdout();
            } else {
                var msg = JsPacket { kind:JS_SIGNAL, id:cmd[1] as i64, .. };
                if cmd[0] == 'c' { js_pack(msg,"__cancel","","",""); }
                else if cmd[0] == 'k' { js_pack(msg,"__evp","","",""); }
                else { js_pack(msg,"__probe","check?q=1","",""); }
                js_post(0,msg);
            }
        }
        assert(completion::descriptor() == fd);
        js_pump();
    }
    js_stopping = true;
    assert(!crypto_current(0,7,7));
    js_slots[0].aborted = true;
    for active in transfer_slots {
        if active.id != 0 { cancel_transfer(active.realm,active.id); }
    }
    while transfer_count > 0 || js_slots[0].queued > 0 {
        assert(completion::descriptor() == fd);
        js_pump();
        if transfer_count > 0 || js_slots[0].queued > 0 {
            assert(linux::wait_one(fd,linux::READ,3000) > 0);
        }
    }
    assert(js_slots[0].pins == 0 && js_slots[0].transfers == 0);
    let stop = JsPacket { kind:JS_STOP, .. };
    js_send_command(0,stop);
    thread_wait(js_slots[0].thread);
    stop_transfers();
    assert(completion::shutdown() == 0);
}
