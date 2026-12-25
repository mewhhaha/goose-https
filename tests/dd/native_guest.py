"""Compose L33 and C37 with the staged HTTPS supervisor and direct compiler pins."""
import os
import shutil
import subprocess
import sys
from unittest.mock import patch

from server_build import GOOSEW, ROOT, SHARED, VENDOR, packages, retirement


def compile_host(work, profile, stage, *, isolation=False, trace=False):
    linux, streams, ev = packages(work)
    from event_loop import replace
    import native_audit

    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    runner = VENDOR / "goose-linux/runner"
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=runner, check=True)
    shutil.copytree(runner, linux, dirs_exist_ok=True)
    ev.dd.OUT.mkdir(exist_ok=True)
    (linux/"build").symlink_to(ev.dd.OUT)
    target = work/"native"
    target.mkdir()
    additions = target/"https"
    additions.mkdir()

    def select(module, src):
        assert module is ev and ev.dd.REV == streams.DD
        entry = streams.select_server(ev, src, native=True, sqlite=SHARED/"sqlite")
        retirement(entry)
        existing = set(src.glob("*.goose"))
        stage(entry)
        modules = set(src.glob("*.goose")) - existing
        for path in modules | {entry}:
            text = path.read_text()
            for module in modules:
                text = text.replace(f"import {module.stem};", f"import transport.{module.stem};")
            (entry if path == entry else additions/path.name).write_text(text)
        return entry

    # Use the audited native linker's own runner installation and event
    # adapter. Keep HTTPS imports separate from guest-only definitions.
    builder = linux/"integration/native_build.py"
    text = replace(builder.read_text(), "    build.unpack(work)", f"""
    (work/"wtime-aot").symlink_to({shutil.which("wtime-aot")!r})""")
    text = replace(text, 'str(work / build.GOOSE / "bin/goosew")', repr(str(GOOSEW)))
    # The host passes raw memory 0 addresses, so keep data stacks there.
    text = replace(text, '"--wasm-memory64", "--wasm-max-pages"', '"--wasm-memory64", "--wasm-fixed-regions", "--wasm-max-pages"')
    # This linker's validator call does not record operand widths, so a dropped
    # 128-bit call result shifts the values below it. goosew emits such drops.
    call = 'text[text.index("    check(wval::validate_module"):]'
    text = replace(text, call, call + '.replace("wval::validate_module(m,", "wval::validate_for_codegen(m,")')
    text = replace(text, '        native_event.install(tree, work / "fixture/server")', '''        native_event.install(tree, work / "fixture/server")
        (tree/"src/transport").symlink_to(work/"https")''')
    builder.write_text(text)
    if not isolation:
        adapter = linux/"integration/native_event.py"
        text = adapter.read_text()
        assert text.count("    let expected = setting(1);") == 2
        text = text.replace("    let expected = setting(1);", "    if !start_generation() { exit(2); }")
        # Preserve the supervisor's pre-stream drain before native reset
        # handling. The latter still owns live socket resets and deadlines.
        text = replace(text, "'    if job.stream_handle < 0 && executor::expired(job.deadline) {'",
                       "'    } else if job.stream_handle < 0 && executor::expired(job.deadline) {'")
        text = replace(text, "    if job.aborted {", "    } else if job.aborted {")
        adapter.write_text(text)
        if trace:
            import phases
            phases.clock(adapter)
        driver = linux/"integration/native_event.goose"
        driver.write_text(replace(driver.read_text(), "if arg_count() == 3", "if arg_count() == 24"))
    with patch.dict(os.environ, GOOSE_OPT="-O0" if profile == "fast" else "-O2"):
        binary = native_audit.compile_and_audit(target, event=True, event_stage=select)
    return ev, target/"fixture/server/event_server.goose", binary
