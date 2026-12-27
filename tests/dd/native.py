"""Trusted Linux x64 runner for DD. Never link these imports into guest code."""
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from time import perf_counter

from stage import ROOT, stage_worker

sys.path.insert(0, str(ROOT / "tests"))
from test import BUILD, GOOSEW
from wtime.check import REV, checkout


def install_file_equal(tree, helper=None):
    # Register only in the trusted worker linker, beside the Linux bindings.
    backend = tree / "src/aot/x64_process.goose"
    runner = tree / "src/aot/support/runner.goose"
    codegen = tree / "src/aot/x64_codegen.goose"
    host = tree / "src/aot/x64_host.goose"
    source = backend.read_text()
    marker = 'name == "wt_ctl" ||'
    if source.count(marker) != 1 or "dd_file_equal" in source:
        raise ValueError("review private DD file ABI")
    fast_marker = "    if !host && slices == 0 { gl_fast_call(a, name, fail); }"
    if source.count(fast_marker) != 1:
        raise ValueError("review private DD fast-call hook")
    source = source.replace(marker, marker + ' name == "dd_file_equal" || name == "dd_gcm_init" || name == "dd_gcm_crypt" || name == "dd_p256_mul" || name == "dd_p256_shamir" || name == "dd_p256_scalars" || name == "dd_sha256_blocks" || name == "dd_sha512_blocks" || name == "dd_x25519" || name == "dd_keccak_f1600" || name == "dd_mlkem_op" ||')
    source = source.replace(fast_marker, fast_marker + "\n    if !host && slices == 0 { dd_fast_call(a, name, fail); }")
    extension = (ROOT / "integrations/dd/https_x64.goose").read_text()
    cg_text = codegen.read_text()
    probe_marker = "    gl_probe_fma(a);"
    if cg_text.count(probe_marker) != 1:
        raise ValueError("review private DD CPUID probe hook")
    cg_text = cg_text.replace(probe_marker, probe_marker + "\n    dd_probe_crypto(a);")
    host_text = host.read_text()
    clock_marker = """fn host_clock(a: X64Asm&) {
    x64_sub_ri(a, true, RSP, 16);
    x64_mov_rr(a, true, RSI, RSP);
    x64_mov_ri32(a, RAX, 228);
    x64_syscall(a);
    x64_mov_rm(a, true, RAX, RSP, 0);
    x64_mov_ri32(a, RDX, 1000000000);
    x64_imul_rr(a, true, RAX, RDX);
    x64_mov_rm(a, true, RDX, RSP, 8);
    x64_add_rr(a, true, RAX, RDX);
    x64_add_ri(a, true, RSP, 16);
}"""
    if host_text.count(clock_marker) != 1:
        raise ValueError("review private DD vDSO clock hook")
    clock = """fn host_clock(a: X64Asm&) {
    let use_sys = x64_new_label(a);
    let vdso_fail = x64_new_label(a);
    let done = x64_new_label(a);
    x64_mov_rm(a, true, RAX, R15, GL_HTTPS_VDSO);
    x64_test_rr(a, true, RAX, RAX);
    x64_jcc(a, CC_E, use_sys);
    // SysV AMD64 call to kernel __vdso_clock_gettime(int clk_id=RDI, struct timespec *tp=RSI).
    // Preserves RDI, R8, R9, R10 (caller-live in host_guest_clock) and aligns RSP to 16 bytes.
    x64_push(a, RDI);
    x64_push(a, R8);
    x64_push(a, R9);
    x64_push(a, R10);
    x64_push(a, RBP);
    x64_mov_rr(a, true, RBP, RSP);
    x64_alu_ri(a, true, 4, RSP, -16);
    x64_sub_ri(a, true, RSP, 16);
    x64_mov_rr(a, true, RSI, RSP);
    a.code.append([0xff, 0xd0]);
    x64_test_rr(a, false, RAX, RAX);
    x64_jcc(a, CC_NE, vdso_fail);
    x64_mov_rm(a, true, RAX, RSP, 0);
    x64_mov_ri32(a, RDX, 1000000000);
    x64_imul_rr(a, true, RAX, RDX);
    x64_mov_rm(a, true, RDX, RSP, 8);
    x64_add_rr(a, true, RAX, RDX);
    x64_mov_rr(a, true, RSP, RBP);
    x64_pop(a, RBP);
    x64_pop(a, R10);
    x64_pop(a, R9);
    x64_pop(a, R8);
    x64_pop(a, RDI);
    x64_jmp(a, done);
    x64_bind(a, vdso_fail);
    x64_mov_rr(a, true, RSP, RBP);
    x64_pop(a, RBP);
    x64_pop(a, R10);
    x64_pop(a, R9);
    x64_pop(a, R8);
    x64_pop(a, RDI);
    x64_bind(a, use_sys);
    x64_sub_ri(a, true, RSP, 16);
    x64_mov_rr(a, true, RSI, RSP);
    x64_mov_ri32(a, RAX, 228);
    x64_syscall(a);
    x64_mov_rm(a, true, RAX, RSP, 0);
    x64_mov_ri32(a, RDX, 1000000000);
    x64_imul_rr(a, true, RAX, RDX);
    x64_mov_rm(a, true, RDX, RSP, 8);
    x64_add_rr(a, true, RAX, RDX);
    x64_add_ri(a, true, RSP, 16);
    x64_bind(a, done);
}"""
    # External linker tests can install Linux independently. Validate both
    # snippets against the verified runner before editing any staged file.
    if helper is None:
        import affinity
        helper = affinity.runner()
    asm = (tree / "src/aot/x64_asm.goose").read_text()
    for line in helper.private_constants(helper.PRIVATE_CONTEXT).splitlines():
        if asm.count(line) != 1:
            raise ValueError(f"incompatible Linux context declaration {line}")
    helper.check_context_uses("https", extension)
    helper.check_context_uses("https", clock)
    backend.write_text(source + "\n" + extension)
    codegen.write_text(cg_text)
    host.write_text(host_text.replace(clock_marker, clock))
    with runner.open("ab") as stream:
        stream.write((ROOT / "integrations/dd/file_equal.inc").read_bytes())


def enable_file_equal(path):
    text = path.read_text()
    marker = "    // OPTIONAL_FILE_EQUAL"
    if text.count(marker) != 1:
        raise ValueError("review snapshot stage")
    path.write_text(text.replace(marker, """    if prior.len == info.size {
        let equal = file_equal(prior, file.handle - 1);
        if equal != 0 { return equal == 1; }
    }""") + '\nextern fn file_equal(data: const u8[:], fd: i64) -> i64 = "dd_file_equal";\n')


def enable_gcm_hw(path):
    text = path.read_text()
    imarker = "    // OPTIONAL_GCM_INIT_HW"
    marker = "    // OPTIONAL_GCM_HW"
    if text.count(imarker) != 1 or text.count(marker) != 1:
        raise ValueError("review gcm hw stage")
    text = text.replace(imarker, """    return dd_gcm_init(key, rk, h_be) == 1;""")
    path.write_text(text.replace(marker, """    return dd_gcm_crypt(g.aes.rk, g.h_be, j0, tag, aad, data, (g.aes.rounds << 1) | (if encrypt { 1 } else { 0 }));""") +
                    '\nextern fn dd_gcm_init(key: const u8[:], rk: u8[:], h_be: u8[:]) -> i64 = "dd_gcm_init";\n'
                    'extern fn dd_gcm_crypt(rk: const u8[:], h_be: const u8[:], j0: const u8[:], tag: u8[:], aad: const u8[:], data: u8[:], flags: i64) -> i64 = "dd_gcm_crypt";\n')


def enable_p256_mul(path):
    text = path.read_text()
    marker = "    // OPTIONAL_P256_MUL"
    smarker = "    // OPTIONAL_P256_SHAMIR"
    scmarker = "    // OPTIONAL_P256_SCALARS"
    if text.count(marker) != 1 or text.count(smarker) != 1 or text.count(scmarker) != 1:
        raise ValueError("review p256 mul stage")
    text = text.replace(marker, """    return dd_p256_mul(a.w, b.w, out.w) == 1;""")
    text = text.replace(smarker, """    return dd_p256_shamir(wnaf, g_tbl, q_pt, out_xz) == 1;""")
    text = text.replace(scmarker, """    return dd_p256_scalars(s, e, r, out) == 1;""")
    path.write_text(text +
                    '\nextern fn dd_p256_mul(a: const u64[:], b: const u64[:], out: u64[:]) -> i64 = "dd_p256_mul";\n'
                    'extern fn dd_p256_shamir(wnaf: const i8[:], g_tbl: const u64[:], q_pt: const u64[:], out_xz: u64[:]) -> i64 = "dd_p256_shamir";\n'
                    'extern fn dd_p256_scalars(s: const u64[:], e: const u64[:], r: const u64[:], out: u64[:]) -> i64 = "dd_p256_scalars";\n')


def enable_keccak_mlkem_hw(build_dir):
    p3 = build_dir / "sha3.goose"
    t3 = p3.read_text()
    m3 = "    // OPTIONAL_KECCAK_HW"
    if t3.count(m3) != 1:
        raise ValueError("review keccak hw stage")
    p3.write_text(t3.replace(m3, """    return dd_keccak_f1600(a, KECCAK_RC) == 1;""") +
                  '\nextern fn dd_keccak_f1600(a: u64[:], rc: const u64[:]) -> i64 = "dd_keccak_f1600";\n')
    pm = build_dir / "mlkem.goose"
    tm = pm.read_text()
    m0 = "    // OPTIONAL_MLKEM_NTT_HW"
    m1 = "    // OPTIONAL_MLKEM_NTT_INV_HW"
    m2 = "    // OPTIONAL_MLKEM_MUL_ACC_HW"
    if tm.count(m0) != 1 or tm.count(m1) != 1 or tm.count(m2) != 1:
        raise ValueError("review mlkem hw stage")
    tm = tm.replace(m0, """    return dd_mlkem_op(0, f, f, f, MLKEM_ZETAS) == 1;""")
    tm = tm.replace(m1, """    return dd_mlkem_op(1, f, f, f, MLKEM_ZETAS) == 1;""")
    tm = tm.replace(m2, """    return dd_mlkem_op(2, h, f, g, MLKEM_GAMMAS) == 1;""")
    pm.write_text(tm +
                  '\nextern fn dd_mlkem_op(op: i64, dst: u32[:], a: const u32[:], b: const u32[:], tbl: const u32[:]) -> i64 = "dd_mlkem_op";\n')


def enable_sha_hw(build_dir):
    p256 = build_dir / "sha256.goose"
    t256 = p256.read_text()
    m256 = "    // OPTIONAL_SHA256_HW"
    if t256.count(m256) != 1:
        raise ValueError("review sha256 hw stage")
    p256.write_text(t256.replace(m256, """    return dd_sha256_blocks(s.h, data, SHA256_K) == 1;""") +
                    '\nextern fn dd_sha256_blocks(h: u32[:], data: const u8[:], k: const u32[:]) -> i64 = "dd_sha256_blocks";\n')
    p512 = build_dir / "sha512.goose"
    t512 = p512.read_text()
    m512 = "    // OPTIONAL_SHA512_HW"
    if t512.count(m512) != 1:
        raise ValueError("review sha512 hw stage")
    p512.write_text(t512.replace(m512, """    return dd_sha512_blocks(s.h, data, SHA512_K) == 1;""") +
                    '\nextern fn dd_sha512_blocks(h: u64[:], data: const u8[:], k: const u64[:]) -> i64 = "dd_sha512_blocks";\n')


def enable_x25519_hw(path):
    text = path.read_text()
    marker = "    // OPTIONAL_X25519_HW"
    if text.count(marker) != 1:
        raise ValueError("review x25519 hw stage")
    path.write_text(text.replace(marker, """    return dd_x25519(scalar, point, out) == 1;""") +
                    '\nextern fn dd_x25519(scalar: const u8[:], point: const u8[:], out: u8[:]) -> i64 = "dd_x25519";\n')


def linker(stage, opt, *, probe=False, bindings=None, large=False):
    # Use the same support build as goose-linux. The release wtime-aot
    # bootstraps this private linker but cannot resolve wt_socket itself.
    data = subprocess.check_output(["git", "-C", checkout(), "archive", REV, "src", "scripts"])
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(stage, filter="data")
    if bindings is not None:
        bindings(stage)
    if probe:
        runner = stage / "src/aot/support/runner.goose"
        source = runner.read_text()
        marker = 'export fn wt_socket(op: i64, fd: i64, arg: i64, ptr: i64, size: i64) -> i64 {\n'
        # 0.18.4 reserves 16 for a resolver. Keep it unreachable from the
        # private TCP_NODELAY probe. Do not mask an ABI change.
        if source.count(marker) != 1:
            raise ValueError("review socket entry")
        socket = source.split(marker)[1].split("export fn")[0]
        if "op == 16" not in socket or any(f"op == {op}" in socket for op in (18, 19)):
            raise ValueError("wt_socket ABI changed, review the private probe")
        bridge = (ROOT / "tests/dd/nodelay_runner.inc").read_text()
        runner.write_text(source.replace(marker, marker + bridge))
    spec = importlib.util.spec_from_file_location("wtime_build", stage / "scripts/build.py")
    wtime = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wtime)
    if large:
        # Same sparse compiler regions and trusted-host decode limit as
        # goose-linux build.py --large-host. Never change guest limits.
        wtime.AOT_PAGES = "4194304"
        features = stage / "src/types/features.goose"
        text = features.read_text()
        marker = "max_instructions: i64 = 10000000,"
        if text.count(marker) != 1:
            raise ValueError("unexpected private decoder configuration")
        features.write_text(text.replace(marker, "max_instructions: i64 = 16000000,"))
    driver = stage / "wtime-aot"
    wtime.build_goose(str(GOOSEW), "src/wtime_aot.goose", [
        *wtime.WASM_MEM64_FLAGS, "--wasm-max-pages", wtime.AOT_PAGES, "--no-daemon", opt,
        "-o", str(driver.with_suffix(".wasm")),
    ], runner=True)
    subprocess.run(["wtime-aot", driver.with_suffix(".wasm"), "--backend", "x64",
                    "-o", driver.with_suffix(".elf")], check=True)
    driver.with_suffix(".elf").chmod(0o700)
    wtime.write_launcher(driver, "wtime-aot.elf")
    return driver


def build(profile, name="worker", *, costs=False, control=None, cuts=False, public_verify=False,
          driver_costs=False, tls_costs=False):
    if tls_costs and not driver_costs:
        raise ValueError("TLS clocks require worker boundary clocks")
    if driver_costs and (not costs or name != "bench_worker" or control or public_verify):
        raise ValueError("driver clocks require the default instrumented benchmark worker")
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    subprocess.run([sys.executable, ROOT / "scripts/prepare.py"], check=True)
    original_json = costs and name == "dd_managed" and control == "original-json"
    stage_worker(session=name in ("dd_serial", "dd_managed"),
                 managed=name == "dd_managed", pool=name == "dd_pool", original_json=original_json)
    enable_file_equal(BUILD / "trust.goose")
    enable_gcm_hw(BUILD / "gcm.goose")
    enable_p256_mul(BUILD / "p256_verify.goose")
    enable_sha_hw(BUILD)
    enable_keccak_mlkem_hw(BUILD)
    enable_x25519_hw(BUILD / "x25519.goose")
    for package in ("goose-linux", "goose-codecs"):
        vendor = ROOT / "vendor" / package
        subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=vendor, check=True)
        for line in (vendor / "SHA256SUMS").read_text().splitlines():
            path = line.split()[1]
            (BUILD / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(vendor / path, BUILD / path)
    if name == "admission":
        shutil.copyfile(ROOT / "integrations/dd/authority.goose", BUILD / "authority.goose")
    if name in ("state", "admission"):
        from stage import stage_generation
        stage_generation(cuts)
    probe = name == "bench_worker"
    if probe:
        shutil.copyfile(ROOT / "tests/dd/nodelay.goose", BUILD / "nodelay.goose")
        tcp = BUILD / "worker_tcp.goose"
        text = tcp.read_text()
        marker = '    let want_rx: i64 ='
        if text.count(marker) != 1:
            raise ValueError("missing benchmark socket hook")
        tcp.write_text(text.replace("import std;", "import std;\nimport nodelay;")
                       .replace(marker, "    if !reused { probe::check(fd); }\n" + marker))
    source = BUILD / (name + ".goose")
    shutil.copyfile(ROOT / "tests/dd" / source.name, source)
    binary = BUILD / f"{name}-tcp-{profile}"
    if cuts:
        assert name == "state"
        binary = binary.with_name(binary.name + "-cuts")
    if public_verify:
        if control is not None or name not in ("bench_worker", "worker", "dd_pool", "dd_serial", "dd_managed"):
            raise ValueError("public-verifier evaluation requires a supported test worker")
        import verify_provider
        verify_provider.select(BUILD)
        binary = binary.with_name(binary.name + "-p256-095")
    if original_json:
        binary = binary.with_name(binary.name + "-original-json")
    elif probe and control == "borrow":
        # Rejected B16 experiment. Never applied by scripts/prepare.py.
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i",
                        ROOT / "tests/dd/borrow-record.patch"], cwd=BUILD, check=True)
        binary = binary.with_name(binary.name + "-borrow")
    elif control is not None:
        # Compare each change independently. All arms retain explicit trust.
        if not probe or control not in ("single", "upstream", "reparse"):
            raise ValueError("invalid benchmark control")
        if control in ("single", "upstream"):
            hs = BUILD / "handshake.goose"
            text = hs.read_text()
            old = "        let point = bignum::x25519_base_comb(c.x25519_sk);\n        return point;"
            if text.count(old) != 1:
                raise ValueError("review x25519_base control boundary")
            hs.write_text(text.replace(old, "        return bignum::x25519_base_comb(c.x25519_sk);"))
            if control == "upstream":
                subprocess.run(["patch", "--batch", "--reverse", "--fuzz=0", "-p1", "-i",
                                ROOT / "scripts/share-public.patch"], cwd=BUILD, check=True)
        else:
            hs = BUILD / "handshake.goose"
            text = hs.read_text()
            old_chain = """        var expiry = 0;
        let e = server_chain_error_leaf(cfg, c.chain, name, expiry, c.peer_leaf);
        if e != x509::OK {
            c.peer_leaf_ready = false;
            c.error = e;
            return fail(c, cert_alert(e), out);
        }
        // Use the exact leaf from the successful path check.
        c.peer_leaf_ready = true;
        c.peer_not_after = expiry;"""
            new_chain = """        let e = server_chain_error(cfg, c.chain, name);
        if e != x509::OK {
            c.peer_leaf_ready = false;
            c.error = e;
            return fail(c, cert_alert(e), out);
        }
        let leaf, el = x509::parse(c.chain[..ct.end]);
        c.peer_not_after = leaf.not_after;"""
            if text.count(old_chain) != 1:
                raise ValueError("review reparse handshake boundary")
            hs.write_text(text.replace(old_chain, new_chain))
            x509_path = BUILD / "x509.goose"
            xt = x509_path.read_text()
            for old_call, new_call in (
                ("return verify_digest_for_key(key_cert, kb, alg, h, salt, dig[..n], sig);",
                 "return verify_digest(key_cert, alg, h, salt, dig[..n], sig);"),
                ("return verify_digest_for_key(key_cert, kb, alg, h, salt, dig, sig);",
                 "return verify_digest(key_cert, alg, h, salt, dig, sig);"),
            ):
                if xt.count(old_call) != 1:
                    raise ValueError("review reparse x509 boundary")
                xt = xt.replace(old_call, new_call)
            x509_path.write_text(xt)
            verify_path = BUILD / "verify.goose"
            vt = verify_path.read_text()
            old_fast_path = "    if depth == 0 && !root.has_name_constraints"
            if vt.count(old_fast_path) != 1:
                raise ValueError("review reparse verify path boundary")
            vt = vt.replace(old_fast_path, "    if false && depth == 0 && !root.has_name_constraints")
            for old_single in (
                "let single_off = pool_single_issuer_off(roots, leaf);",
                "let single_off = pool_single_issuer_off(roots, top);",
            ):
                if vt.count(old_single) != 1:
                    raise ValueError("review reparse single issuer boundary")
                vt = vt.replace(old_single, "let single_off = -2;")
            verify_path.write_text(vt)
            pool_path = BUILD / "pool.goose"
            pt = pool_path.read_text()
            old_pool = """    // Stable partition in one scan. Parse a subject candidate once and
    // still check the full name and identifier after each hash match.
    var rest: i64[>..] = [];
    var off = 0;
    for i in p.n {
        let at = off;
        off = pool_next(p, off);
        if pool_u32(p, at + PH_SUBJECT) != h { continue; }
        let cand, e = parse(pool_der_at(p, at));
        if e != OK || cand.der[cand.subject.start..cand.subject.end] != name { continue; }
        let key_match = has_aki && pool_u32(p, at + PH_KEY_ID) == hk && cand.der[cand.ski.off..cand.ski.end] == aki;
        if !has_aki || key_match { out.push(i); } else { rest.push(i); }
    }
    if rest.len != 0 { out.append(rest[..]); }"""
            new_pool = """    for pass in 2 {
        var off = 0;
        for i in p.n {
            let at = off;
            off = pool_next(p, off);
            if pool_u32(p, at + PH_SUBJECT) != h { continue; }
            let cand, e = parse(pool_der_at(p, at));
            if e != OK || cand.der[cand.subject.start..cand.subject.end] != name { continue; }
            let key_match = has_aki && pool_u32(p, at + PH_KEY_ID) == hk && cand.der[cand.ski.off..cand.ski.end] == aki;
            if (pass == 0) == key_match { out.push(i); }
        }
    }"""
            if pt.count(old_pool) != 1:
                raise ValueError("review reparse pool boundary")
            pool_path.write_text(pt.replace(old_pool, new_pool))
        binary = binary.with_name(binary.name + "-" + control)
    if costs and name == "dd_managed":
        from queue_bench import trace
        trace(BUILD)
        binary = binary.with_name(binary.name + "-costs")
    elif costs:
        if not probe:
            raise ValueError("cost instrumentation requires bench_worker")
        import instrument
        instrument.stage(BUILD, reparse=control == "reparse", borrow=control == "borrow",
                         public_verify=public_verify, driver_costs=driver_costs, tls_costs=tls_costs)
        suffix = "-driver-costs" if driver_costs else "-costs"
        binary = binary.with_name(binary.name + ("-tls-costs" if tls_costs else suffix))
    module = binary.with_suffix(".wasm")
    opt = "-O0" if profile == "fast" else "-O2"
    native = ["--baseline"] if profile == "fast" else []
    start = perf_counter()
    subprocess.run([GOOSEW, source, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages", "65535", opt, "-o", module],
                   cwd=BUILD, check=True)
    middle = perf_counter()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        def bindings(tree):
            import affinity
            install_file_equal(tree, affinity.install(tree))
        driver = linker(Path(tmp), opt, probe=probe, bindings=bindings)
        linked = perf_counter()
        subprocess.run([driver, module, "--backend", "x64", "--guard-pages",
                        *native, "-o", binary], check=True)
    print(f"{name} {profile} goosew {middle-start:.3f}s linker {linked-middle:.3f}s "
          f"native {perf_counter()-linked:.3f}s {binary.stat().st_size} bytes", flush=True)
    return binary
