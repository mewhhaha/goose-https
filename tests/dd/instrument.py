"""Insert monotonic clocks into disposable benchmark sources only."""
from pathlib import Path
import shutil


def surround(text, marker, before, after):
    lines = [line for line in text.splitlines() if line.strip().startswith(marker)]
    if len(lines) != 1 or not lines[0].endswith(";"):
        raise ValueError(f"check timing boundary {marker}")
    line = lines[0]
    return text.replace(line, f"{before}\n{line}\n{after}")


def stage(build):
    shutil.copyfile(Path(__file__).with_name("costs.goose"), build / "costs.goose")
    # Keep profiling out of the protocol API and the ordinary benchmark.
    for name, points in {
        "worker_http": [("https::start(", "start")],
        "https": [("tls::client_start(", "hello")],
        "worker_tcp": [("let fd = linux::start_connect(", "connect"),
                       ("let count = linux::wait(", "wait"),
                       ("let n = linux::write(", "io"),
                       ("let n = linux::read(", "io"),
                       ("https::feed(", "feed")],
    }.items():
        path = build / (name + ".goose")
        text = path.read_text()
        imports = "import costs;\n" + ("" if "import os;" in text else "import os;\n")
        text = text.replace("import std;", imports + "import std;")
        for index, (marker, counter) in enumerate(points):
            before = f"let tick{index} = clock_ns();"
            after = f"costs::{counter} += clock_ns() - tick{index};"
            if counter == "feed":
                before = "let negotiating = c.state == https::HANDSHAKE; " + before
                after = (f"if negotiating {{ costs::handshake += clock_ns() - tick{index}; }} "
                         f"else {{ costs::response += clock_ns() - tick{index}; }}")
            text = surround(text, marker, before, after)
        path.write_text(text)
    worker = build / "bench_worker.goose"
    text = worker.read_text().replace("import std;", "import std;\nimport costs;")
    worker.write_text(surround(text, "write_stdout(res.body", "", "costs::report();"))
