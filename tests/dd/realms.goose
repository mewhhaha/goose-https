// Appended only to the instrumented full ELF. Run actual JS modules in
// separate DD heaps. Hold an owner request to make rotation deterministic.
const REVIEW_MODULE: const u8[:] = __MODULE__;

fn review_prepare(dep: const u8[:], name: const u8[:]) -> WorkerEntry {
    var candidate = WorkerEntry {};
    var err: u8[>..] = [];
    var src: u8[>..] = [];
    format(src,"// ",dep,"\n",REVIEW_MODULE);
    let cfg = "{\"bindings\":[{\"type\":\"service\",\"binding\":\"PEER\",\"service\":\"beta\"}]}";
    if !rt_prepare_worker(candidate,name,dep,src[..],cfg,"[]","[]","",false,0,err) {
        write_stderr(err[..]); assert(false);
    }
    return candidate;
}

fn review_idle() {
    let until = clock_ns()+5000000000;
    loop {
        let fd = completion::descriptor();
        js_pump();
        if !js_pending() { break; }
        assert(clock_ns() < until);
        let _n = linux::wait_one(fd,linux::READ,10);
    }
    for lane in js_slots {
        assert(lane.queued == 0 && lane.pins == 0 && lane.bytes == 0 && lane.transfers == 0);
    }
    assert(transfer_count == 0 && js_services.len == 0);
}

fn review_post(slot: i64, seq: i64, path: const u8[:]) {
    var msg = JsPacket { kind:JS_SIGNAL, id:seq, .. };
    js_pack(msg,"__realm",path,"","");
    assert(js_room(slot,msg.data.len));
    js_post(slot,msg);
}

fn review_call(slot: i64, seq: i64, path: const u8[:]) {
    review_post(slot,seq,path);
    review_idle();
}

// Stop at the actual RPC, without a sleep-based race or bypassing js_bridge.
fn review_owner(slot: i64) -> JsPacket {
    let until = clock_ns()+3000000000;
    loop {
        let msg, ready = qpoll<JsPacket>();
        if ready {
            assert(msg.op == JS_CRYPTO_OWNER && msg.slot == slot && msg.data.len == 0);
            assert(crypto_current(msg.slot,msg.num,msg.id));
            return msg;
        }
        assert(clock_ns() < until);
        sleep_ms(1);
    }
}

fn review_answer(msg: const JsPacket&, expected: bool) {
    var reply = JsPacket {};
    js_bridge(msg,reply);
    assert((reply.kind == VK_BOOL && reply.id == 1) == expected);
    js_send_answer(msg.slot,reply);
}

fn review_realms() {
    var grant: u8[>..] = [];
    assert(read_stdin(grant,40) && grant.len == 40);
    let epoch, valid = binary::read_i64le(grant[..],0);
    assert(valid && ddhttp::configure(epoch,grant[8..]));
    assert(completion::descriptor() >= 3);
    js_slots.resize(3,JsSlot {});
    let alpha = review_prepare("v1","alpha");
    rt_publish_worker("alpha",alpha);
    let beta = review_prepare("v1","beta");
    rt_publish_worker("beta",beta);
    let a = js_find(alpha.realm);
    let b = js_find(beta.realm);
    assert(a == 0 && b == 1);
    write_stdout("ready\n"); flush_stdout();
    var go: u8[>..] = [];
    assert(read_stdin(go,1) && go[..] == "+");
    review_call(a,1,"read");
    review_call(a,2,"first");
    review_call(b,3,"read");
    review_call(b,4,"second");
    review_call(a,5,"read");
    review_call(b,6,"read");
    review_call(a,7,"send");
    assert(transfer_seq == 1);
    review_call(a,8,"hash");
    review_call(a,9,"derive");
    review_call(a,10,"aes");
    review_call(a,11,"errors");
    review_call(a,12,"limited");
    // Abort while the first provider call is waiting for the socket loop.
    let old = js_slots[a].instance;
    review_post(a,90,"read");
    review_post(a,91,"read");
    let pending = review_owner(a);
    js_abort(a,"fixture cancellation");
    assert(!crypto_current(a,alpha.realm,old));
    review_answer(pending,false);
    review_idle();
    assert(js_find(alpha.realm) < 0);
    let idx = rt_find_worker("alpha");
    assert(idx >= 0 && js_acquire(idx) == a);
    review_idle();
    let fresh = js_slots[a].instance;
    assert(fresh > old && !crypto_current(a,alpha.realm,old));
    assert(!crypto_current(b,alpha.realm,fresh) && !crypto_current(a,beta.realm,fresh));
    assert(!crypto_current(a,alpha.realm,js_slots[b].instance));
    review_call(a,13,"read");
    review_call(b,14,"read");
    review_call(a,15,"first");
    review_call(a,16,"read");

    let replacement = review_prepare("v2","alpha");
    let c = js_find(replacement.realm);
    assert(c == 2 && replacement.realm != alpha.realm);
    // All slots have outstanding work. The scheduler cannot evict one.
    review_post(a,17,"read");
    review_post(b,18,"read");
    review_post(c,19,"read");
    assert(!js_room(b,100663296) && js_reserve(beta) < 0);
    review_idle();
    // Publish v2 between compute and release. The queued second operation
    // must also be denied. No old result may reach the next heap.
    review_post(a,92,"read");
    review_post(a,93,"read");
    let start = review_owner(a);
    review_answer(start,true);
    let finish = review_owner(a);
    rt_publish_worker("alpha",replacement);
    assert(g_rt.workers[idx].generation == 2 && !crypto_current(a,alpha.realm,fresh));
    review_answer(finish,false);
    review_idle();
    assert(js_find(alpha.realm) < 0 && review_rejected == 2);
    review_call(c,20,"read");
    review_call(c,21,"second");
    review_call(c,22,"read");
    let rollback = review_prepare("v1","alpha");
    rt_publish_worker("alpha",rollback);
    review_idle();
    assert(g_rt.workers[idx].generation == 3 && js_find(replacement.realm) < 0);
    assert(rollback.realm > replacement.realm && js_find(rollback.realm) == a);
    assert(!crypto_current(a,alpha.realm,old) && !crypto_current(a,alpha.realm,fresh));
    review_call(a,23,"read");
    review_call(a,24,"first");
    review_call(a,25,"read");
    review_call(b,26,"read");
    review_call(a,27,"send");
    assert(transfer_seq == 2);
    write_stdout("done\n"); flush_stdout();
    assert(linux::wait_one(ddhost::generation_watch(),linux::READ,5000) > 0);
    js_shutdown();
    assert(completion::shutdown() == 0);
}
