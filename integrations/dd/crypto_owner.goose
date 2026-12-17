// Included in the pinned DD scheduler by register_evp.py. No JS value
// supplies this identity. The command and answer use DD's existing queues.
const JS_CRYPTO_OWNER: i64 = 91;
var js_crypto_realm: i64 = -1;
var js_crypto_instance: i64 = -1;

fn crypto_current(slot: i64, realm: i64, instance: i64) -> bool {
    if js_stopping || !ddhttp::armed || slot < 0 || slot >= js_slots.len ||
       realm <= 0 || instance <= 0 { return false; }
    let lane = js_slots[slot];
    return !lane.aborted && !lane.retiring && lane.realm == realm && lane.instance == instance;
}

fn crypto_confirm() -> bool {
    let query = JsPacket { op:JS_CRYPTO_OWNER, slot:js_self, id:js_crypto_instance, num:js_crypto_realm, .. };
    if !qput(query) { return false; }
    dd_notify();
    let answer = js_get_answer(js_self);
    return answer.kind == VK_BOOL && answer.id == 1;
}
