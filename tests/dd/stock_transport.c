// Portable stock DD/libcurl + OpenSSL benchmark oracle (same protocol as transport.c).
// No C object is linked into any Goose executable.
#define _DEFAULT_SOURCE
#include "curl.c"
#include <stdio.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

typedef struct {
    curl_socket_t fd;
    int expected, verified;
} Check;

static int remember_socket(void *opaque, curl_socket_t fd, curlsocktype purpose) {
    if (purpose != CURLSOCKTYPE_IPCXN) return CURL_SOCKOPT_ERROR;
    ((Check *)opaque)->fd = fd;
    return CURL_SOCKOPT_OK;
}

static int verify_socket(void *opaque, char *remote, char *local, int port, int local_port) {
    (void)remote; (void)local; (void)port; (void)local_port;
    Check *check = opaque;
    int value = -1;
    socklen_t len = sizeof value;
    if (getsockopt(check->fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) ||
        len != sizeof value || value != check->expected) return CURL_PREREQFUNC_ABORT;
    check->verified++;
    return CURL_PREREQFUNC_OK;
}

static int field(Bytes *dst, uint32_t length, uint32_t limit) {
    if (length > limit) return 0;
    dst->len = length;
    dst->ptr = malloc(length + 1);
    if (!dst->ptr || fread(dst->ptr, 1, length, stdin) != length) return 0;
    dst->ptr[length] = 0;
    return 1;
}

static int transaction(struct curl_slist *route, const char *ca, int setting, int cache, int keep) {
    uint32_t in[5];
    size_t got = fread(in, 1, sizeof in, stdin);
    if (!got && feof(stdin)) return 0;
    Bytes method, url, headers, body;
    if (got != sizeof in || !in[0] || in[0] > 30000 ||
        !field(&method, in[1], 16) || !field(&url, in[2], 16384) ||
        !field(&headers, in[3], 65536) || !field(&body, in[4], 8388608)) return -1;
    uint8_t authority[1024];
    int64_t n = http_authority(url, (Bytes){authority, sizeof authority});
    if (url.len < 8 || memcmp(url.ptr, "https://", 8) ||
        !((n == 17 && !memcmp(authority, "fixture.test:8443", 17)) ||
          (n == 15 && !memcmp(authority, "other.test:8443", 15)))) return -1;
    if (!easy) easy = curl_easy_init();
    if (!easy || curl_easy_setopt(easy, CURLOPT_PROXY, "") ||
        curl_easy_setopt(easy, CURLOPT_CONNECT_TO, route) ||
        curl_easy_setopt(easy, CURLOPT_CAINFO, ca)) return -1;
    static curl_socket_t previous = CURL_SOCKET_BAD;
    Check check = {keep ? previous : CURL_SOCKET_BAD, setting < 0 ? 1 : setting, 0};
    const char extra[] = "Accept:\nContent-Type:\nConnection: close\nAccept-Encoding: identity\n";
    const char persistent[] = "Accept:\nContent-Type:\nAccept-Encoding: identity\n";
    const char *additional = keep ? persistent : extra;
    size_t length = strlen(additional);
    uint8_t *p = realloc(headers.ptr, headers.len + length + 1);
    if (!p) return -1;
    headers.ptr = p;
    memcpy(p + headers.len, additional, length + 1);
    headers.len += length;
    if ((setting >= 0 && curl_easy_setopt(easy, CURLOPT_TCP_NODELAY, (long)setting)) ||
        curl_easy_setopt(easy, CURLOPT_SOCKOPTFUNCTION, remember_socket) ||
        curl_easy_setopt(easy, CURLOPT_SOCKOPTDATA, &check) ||
        curl_easy_setopt(easy, CURLOPT_PREREQFUNCTION, verify_socket) ||
        curl_easy_setopt(easy, CURLOPT_PREREQDATA, &check) ||
        curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1) ||
        curl_easy_setopt(easy, CURLOPT_CAPATH, NULL) ||
        (!cache && curl_easy_setopt(easy, CURLOPT_CA_CACHE_TIMEOUT, 0L)) ||
        curl_easy_setopt(easy, CURLOPT_SSL_SESSIONID_CACHE, 0L) ||
        curl_easy_setopt(easy, CURLOPT_FORBID_REUSE, keep ? 0L : 1L)) return -1;
    int64_t status = http_perform(method, url, headers, body, in[0], 0, 0);
    if (check.verified != 1) return -1;
    if (keep) previous = check.fd;
    free(method.ptr);
    free(url.ptr);
    free(headers.ptr);
    free(body.ptr);
    uint32_t out[4] = {status < 0 ? 0 : (uint32_t)status};
    for (int i = 0; i < 3; i++) {
        if (http_size(i) > (i == 2 ? 8388608 : 65536)) return -1;
        out[i + 1] = (uint32_t)http_size(i);
    }
    if (fwrite(out, 1, sizeof out, stdout) != sizeof out) return -1;
    for (int i = 0; i < 3; i++) {
        size_t size = out[i + 1];
        uint8_t *buf = malloc(size + 1);
        if (!buf) return -1;
        http_take(i, (Bytes){buf, size});
        if (fwrite(buf, 1, size, stdout) != size) return -1;
        free(buf);
    }
    return fflush(stdout) ? -1 : 1;
}

int main(int argc, char **argv) {
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if (argc != 5 || !v->ssl_version || strncmp(v->ssl_version, "OpenSSL/", 8)) return 2;
    char address[64];
    int port = atoi(argv[1]);
    if (port < 1 || port > 65535) return 2;
    snprintf(address, sizeof address, "::127.0.0.1:%d", port);
    struct curl_slist *route = curl_slist_append(NULL, address);
    if (!route) return 2;
    int keep = !strcmp(argv[3], "keep");
    int cache = keep || !strcmp(argv[3], "cache");
    int setting = !strcmp(argv[4], "on") ? 1 : !strcmp(argv[4], "off") ? 0 : -1;
    unsigned count = 0;
    int rc;
    while ((rc = transaction(route, argv[2], setting, cache, keep)) > 0) count++;
    http_close();
    curl_slist_free_all(route);
    fprintf(stderr, "%u\n", count);
    return rc < 0 ? 3 : 0;
}
