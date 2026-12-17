// Appended to the staged DD queue. The four typed mailboxes provide a
// single addressed decision per parked worker, independent of job slots.
struct Lane0 { ticket: i64 }
struct Lane1 { ticket: i64 }
struct Lane2 { ticket: i64 }
struct Lane3 { ticket: i64 }
struct Retired { serial: i64 }

fn limit_receipts() {
    qlimit<Lane0>(1);
    qlimit<Lane1>(1);
    qlimit<Lane2>(1);
    qlimit<Lane3>(1);
    qlimit<Retired>(1);
}

fn decision(lane: i64) -> i64 {
    if lane == 0 { let v = qget<Lane0>(); return v.ticket; }
    if lane == 1 { let v = qget<Lane1>(); return v.ticket; }
    if lane == 2 { let v = qget<Lane2>(); return v.ticket; }
    assert(lane == 3);
    let v = qget<Lane3>();
    return v.ticket;
}

fn resolve_lease(lane: i64, serial: i64, keep: bool) {
    assert(serial > 0 && lane >= 0 && lane < 4);
    let ticket = if keep { serial } else { -serial };
    if lane == 0 { assert(qput(Lane0 { ticket })); }
    else if lane == 1 { assert(qput(Lane1 { ticket })); }
    else if lane == 2 { assert(qput(Lane2 { ticket })); }
    else { assert(qput(Lane3 { ticket })); }
    if !keep {
        // The controller processes one terminal result at a time. Do not
        // recycle the slot before the revoked lease has actually closed.
        let retired = qget<Retired>();
        assert(retired.serial == serial);
    }
}
