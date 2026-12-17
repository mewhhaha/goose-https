// Staged in DD's outbound entry. Reserve 4 KiB for queue metadata.
const RESULT_LIMIT: i64 = 61440;

fn result_too_large(out: u8[>..]&) {
    out.clear();
    out.append("{\"error\":\"result exceeds queue limit\"}");
}

// Call only after dispatch, verification, framing, decoding and DD header
// formatting have succeeded. The bounded response size makes this exact
// even at the final padded quartet. The RFC 4648 alphabet and '=' need
// no escapes in a JSON string, unlike the preceding URL and headers.
fn finish_result(out: u8[>..]&, body: const u8[:]) {
    out.append("],\"body_b64\":\"");
    let encoded = ((body.len + 2) / 3) * 4;
    if out.len + encoded + 2 > RESULT_LIMIT {
        result_too_large(out);
        return;
    }
    base64::encode(out, body);
    out.append("\"}");
}
