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


def install_file_equal(tree):
    # Register only in the trusted worker linker, beside the Linux bindings.
    backend = tree / "src/aot/x64_process.goose"
    runner = tree / "src/aot/support/runner.goose"
    source = backend.read_text()
    marker = 'name == "wt_ctl" ||'
    if source.count(marker) != 1 or "dd_file_equal" in source:
        raise ValueError("review private DD file ABI")
    backend.write_text(source.replace(marker, marker+' name == "dd_file_equal" ||'))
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
        if source.count(marker) != 1 or "op == 16" in source.split(marker)[1].split("export fn")[0]:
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
        "--target", "wasm-direct", "--wasm-memory64", "--wasm-max-pages",
        wtime.AOT_PAGES, "--no-daemon", opt, "-o", str(driver.with_suffix(".wasm")),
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
        marker = '    var buf: u8[18437]'
        if text.count(marker) != 1:
            raise ValueError("missing benchmark socket hook")
        tcp.write_text(text.replace("import std;", "import std;\nimport nodelay;")
                       .replace(marker, "    probe::check(fd);\n" + marker))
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
        changes = {
            "single": ["x25519-return.patch"],
            "upstream": ["x25519-return.patch", "share-public.patch"],
            "reparse": ["verification-inputs.patch"],
        }
        if not probe or control not in changes:
            raise ValueError("invalid benchmark control")
        for patch in changes[control]:
            subprocess.run(["patch", "--batch", "--reverse", "--fuzz=0", "-p1", "-i",
                            ROOT / "scripts" / patch], cwd=BUILD, check=True)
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
    subprocess.run([GOOSEW, source, "--wasm-outline", "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-max-pages", "65535", opt, "-o", module],
                   cwd=BUILD, check=True)
    middle = perf_counter()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        def bindings(tree):
            if name in ("dd_pool", "dd_managed"):
                import affinity
                affinity.install(tree)
            install_file_equal(tree)
        driver = linker(Path(tmp), opt, probe=probe, bindings=bindings)
        linked = perf_counter()
        subprocess.run([driver, module, "--backend", "x64", "--guard-pages",
                        *native, "-o", binary], check=True)
    print(f"{name} {profile} goosew {middle-start:.3f}s linker {linked-middle:.3f}s "
          f"native {perf_counter()-linked:.3f}s {binary.stat().st_size} bytes", flush=True)
    return binary
