// goosew's bundled Wasm host supplies the wall clock and CSPRNG.
// Test imports supply inputs and move raw bytes on an inherited socket pair.
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

const [, , runtime, wasm, fd, roots, host] = process.argv;
const { loadGoose } = await import(pathToFileURL(runtime));
const socket = Number(fd);
function view(slice, len) {
  if (program.memory64) {
    return new Uint8Array(program.exports.memory.buffer, Number(slice), Number(len));
  }
  const offset = Number(BigInt.asUintN(32, slice));
  const size = Number(slice >> 32n);
  return new Uint8Array(program.exports.memory.buffer, offset, size);
}

const program = await loadGoose(fs.readFileSync(wasm), {
  imports: { env: {
    fixture_option(index, ...slice) {
      const data = index === 0n ? fs.readFileSync(roots) : Buffer.from(host);
      view(...slice).set(data);
      return BigInt(data.length);
    },
    fixture_read(...slice) {
      return BigInt(fs.readSync(socket, view(...slice).subarray(0, 97)));
    },
    fixture_write(...slice) {
      let bytes = view(...slice);
      while (bytes.length) {
        const n = fs.writeSync(socket, bytes);
        if (!n) throw new Error('short write');
        bytes = bytes.subarray(n);
      }
    },
  } },
  throwOnError: true,
});
try {
  const result = program.run();
  process.stdout.write(result.stdoutBytes);
  process.stderr.write(result.stderrBytes);
  process.exitCode = result.exitCode;
} finally {
  await program.dispose();
}
