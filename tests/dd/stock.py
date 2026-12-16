"""Independent test-only encoders from Debian 13. No Goose FFI."""
from ctypes import (CDLL, POINTER, byref, c_int, c_size_t, c_void_p,
                    create_string_buffer)


def function(lib, name, result, *args):
    f = getattr(lib, name)
    f.restype = result
    f.argtypes = args
    return f


br = CDLL("libbrotlienc.so.1")
zs = CDLL("libzstd.so.1")
if br.BrotliEncoderVersion() != 0x1001000 or zs.ZSTD_versionNumber() != 10507:
    raise RuntimeError("DD fixture generation requires Brotli 1.1.0 and Zstandard 1.5.7")
br_compress = function(br, "BrotliEncoderCompress", c_int, c_int, c_int, c_int,
                       c_size_t, c_void_p, POINTER(c_size_t), c_void_p)
zs_create = function(zs, "ZSTD_createCCtx", c_void_p)
zs_free = function(zs, "ZSTD_freeCCtx", c_size_t, c_void_p)
zs_set = function(zs, "ZSTD_CCtx_setParameter", c_size_t, c_void_p, c_int, c_int)
zs_compress = function(zs, "ZSTD_compress2", c_size_t, c_void_p, c_void_p, c_size_t,
                       c_void_p, c_size_t)


def brotli(data):
    out = create_string_buffer(2 * len(data) + 1024)
    size = c_size_t(len(out))
    if not br_compress(4, 20, 0, len(data), data, byref(size), out):
        raise RuntimeError("Brotli fixture compression failed")
    return out.raw[:size.value]


def zstd(data, *, size=True):
    ctx = zs_create()
    if not ctx:
        raise MemoryError("Zstd context")
    try:
        # ZSTD_c_contentSizeFlag, ZSTD_c_checksumFlag.
        for param, value in ((200, int(size)), (201, 1)):
            if zs_set(ctx, param, value) > 1:
                raise RuntimeError(f"Zstd fixture parameter {param} failed")
        out = create_string_buffer(2 * len(data) + 1024)
        n = zs_compress(ctx, out, len(out), data, len(data))
        if n > len(out) or not out[4][0] & 4:
            raise RuntimeError("Zstd fixture compression or checksum flag failed")
        return out.raw[:n]
    finally:
        zs_free(ctx)
