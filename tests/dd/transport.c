// Test-only pipe endpoint for DD's unchanged native adapter. Trusted local
// inputs, Linux x64 little endian. No C is linked with a Goose executable.
#define _DEFAULT_SOURCE
#include "curl.c"
#include <stdio.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

// Verify the active TCP socket after connect, before the HTTP request.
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

// In DD the controller calls http_cancel_set. Our one-shot fallback
// process receives the same independent wakeup as the Goose driver.
static void *wait_cancel(void *arg) {
    struct pollfd *events = arg;
    int n;
    do { n = poll(events, 2, -1); } while (n < 0 && errno == EINTR);
    if (n < 0 || events[0].revents) http_cancel_set(0, 1);
    return NULL;
}

static int field(Bytes *dst, uint32_t length, uint32_t limit) {
    if (length > limit) return 0;
    dst->len = length;
    dst->ptr = malloc(length + 1);
    if (!dst->ptr || fread(dst->ptr, 1, length, stdin) != length) return 0;
    dst->ptr[length] = 0;
    return 1;
}

static int transaction(struct curl_slist *route, const char *ca, int setting, int cancel_fd, int installed, int cache, int keep, int coded) {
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
    // DD calls curl_easy_reset after every transfer. Reapply the mapping
    // and CA every time, including warm runs. Retain peer and name checks.
    if (!easy) easy = curl_easy_init();
    if (!easy || curl_easy_setopt(easy, CURLOPT_PROXY, "") ||
        curl_easy_setopt(easy, CURLOPT_CONNECT_TO, route) ||
        (strcmp(ca, "system") && curl_easy_setopt(easy, CURLOPT_CAINFO, ca))) return -1;
    int matched = cancel_fd < 0;
    static curl_socket_t previous = CURL_SOCKET_BAD;
    Check check = {keep ? previous : CURL_SOCKET_BAD, setting < 0 ? 1 : setting, 0};
    if (matched) {
        const char extra[] = "Accept:\nContent-Type:\nConnection: close\nAccept-Encoding: identity\n";
        const char persistent[] = "Accept:\nContent-Type:\nAccept-Encoding: identity\n";
        // Keep DD's native ACCEPT_ENCODING negotiation for live C34.
        const char encoded[] = "Accept:\nContent-Type:\nConnection: close\n";
        const char *additional = coded ? encoded : keep ? persistent : extra;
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
            (installed && curl_easy_setopt(easy, CURLOPT_CAPATH, NULL)) ||
            (!cache && curl_easy_setopt(easy, CURLOPT_CA_CACHE_TIMEOUT, 0L)) ||
            curl_easy_setopt(easy, CURLOPT_SSL_SESSIONID_CACHE, 0L) ||
            curl_easy_setopt(easy, CURLOPT_FORBID_REUSE, keep ? 0L : 1L)) return -1;
    }
    int done[2];
    pthread_t watcher;
    struct pollfd events[2] = {{cancel_fd, POLLIN, 0}, {-1, POLLIN, 0}};
    if (cancel_fd >= 0) {
        if (pipe(done)) return -1;
        events[1].fd = done[0];
        http_cancel_set(0, 0);
        if (pthread_create(&watcher, NULL, wait_cancel, events)) return -1;
    }
    int64_t status = http_perform(method, url, headers, body, in[0], 0, 0);
    if (cancel_fd >= 0) {
        close(done[1]);
        if (pthread_join(watcher, NULL)) return -1;
        close(done[0]);
    }
    if (matched && check.verified != 1) return -1;
    if (keep) previous = check.fd;
    free(method.ptr);
    free(url.ptr);
    free(headers.ptr);
    free(body.ptr);
    uint32_t out[4] = {status < 0 ? 0 : (uint32_t)status};
    for (int i = 0; i < 3; i++) {
        if (http_size(i) > (i == 2 ? 8388608 : 65536)) return -1;
        out[i+1] = (uint32_t)http_size(i);
    }
    if (fwrite(out, 1, sizeof out, stdout) != sizeof out) return -1;
    for (int i = 0; i < 3; i++) {
        size_t size = out[i+1];
        uint8_t *p = malloc(size + 1);
        if (!p) return -1;
        http_take(i, (Bytes){p, size});
        if (fwrite(p, 1, size, stdout) != size) return -1;
        free(p);
    }
    return fflush(stdout) ? -1 : 1;
}

int main(int argc, char **argv) {
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if ((argc != 4 && argc != 5) || strcmp(v->version, "8.14.1") || !v->ssl_version ||
        strncmp(v->ssl_version, "OpenSSL/", 8)) return 2;
    char address[64];
    int port = atoi(argv[1]);
    if (port < 1 || port > 65535) return 2;
    snprintf(address, sizeof address, "::127.0.0.1:%d", port);
    struct curl_slist *route = curl_slist_append(NULL, address);
    if (!route) return 2;
    int keep = !strcmp(argv[3], "keep");
    int cache = keep || !strcmp(argv[3], "cache");
    int coded = !strcmp(argv[3], "coded");
    int installed = coded || cache || !strcmp(argv[3], "reload");
    int rc, matched = installed || !strcmp(argv[3], "matched");
    if (!matched && argc == 5 && !strcmp(argv[2], "system")) {
        // The D8 reference runs with the compiled defaults. Only the
        // disposable oracle child enters this private filesystem.
        const char *file = NULL, *dir = NULL;
        easy = curl_easy_init();
        if (!easy || curl_easy_getinfo(easy, CURLINFO_CAINFO, &file) ||
            curl_easy_getinfo(easy, CURLINFO_CAPATH, &dir) || !file || !dir ||
            strcmp(file, "/etc/ssl/certs/ca-certificates.crt") || strcmp(dir, "/etc/ssl/certs") ||
            chroot(argv[4]) || chdir("/")) {
            fputs("unsupported default trust paths or missing test chroot capability\n", stderr);
            return 2;
        }
    } else if (argc != (matched ? 5 : 4)) return 2;
    int setting = -1;
    if (matched) {
        if (!strcmp(argv[4], "on")) setting = 1;
        else if (!strcmp(argv[4], "off")) setting = 0;
        else if (strcmp(argv[4], "default")) return 2;
    }
    int cancel_fd = matched ? -1 : atoi(argv[3]);
    if (!matched && cancel_fd < 3) return 2;
    unsigned count = 0;
    while ((rc = transaction(route, argv[2], setting, cancel_fd, installed, cache, keep, coded)) > 0) count++;
    http_close();
    curl_slist_free_all(route);
    fprintf(stderr, "%u\n", count);
    return rc < 0 ? 3 : 0;
}
