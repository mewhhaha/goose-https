// Test executable only. Include the unmodified pinned DD adapter so the
// fixture can configure its first easy handle before http_perform runs.
#include "curl.c"
#include <stdio.h>
#include <inttypes.h>

static Bytes bytes(const char *text) {
    return (Bytes){(uint8_t *)text, strlen(text)};
}

static void *cancel_on_input(void *unused) {
    (void)unused;
    if (getchar() == 'x') http_cancel_set(0, 1);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 7) return 2;
    if (strcmp(curl_version_info(CURLVERSION_NOW)->version, "8.14.1")) {
        fputs("reference requires libcurl 8.14.1\n", stderr);
        return 2;
    }
    Bytes url = bytes(argv[1]);
    uint8_t authority[1024];
    int64_t n = http_authority(url, (Bytes){authority, sizeof(authority)});
    if (n <= 0) return 3;
    easy = curl_easy_init();
    struct curl_slist *route = curl_slist_append(NULL, argv[2]);
    // Never use ambient proxy settings. Keep libcurl's default peer and name
    // verification. The local CA and physical connection address are explicit.
    if (!easy || !route || curl_easy_setopt(easy, CURLOPT_PROXY, "") ||
        curl_easy_setopt(easy, CURLOPT_CONNECT_TO, route) ||
        curl_easy_setopt(easy, CURLOPT_CAINFO, argv[3])) return 2;
    pthread_t watcher;
    int cancel = atoi(argv[5]);
    if (cancel && pthread_create(&watcher, NULL, cancel_on_input, NULL)) return 2;
    Bytes body = { (uint8_t *)"a\0b", 3 };
    if (strcmp(argv[6], "POST")) body.len = 0;
    int64_t status = http_perform(bytes(argv[6]), url, bytes("X-Test: goose\n"),
                                  body, atoi(argv[4]), 0, 0);
    if (cancel) pthread_join(watcher, NULL);
    printf("%" PRId64 " %" PRId64 " %" PRId64 " %" PRId64 " %" PRId64 "\n",
           status, n, http_size(0), http_size(1), http_size(2));
    fwrite(authority, 1, (size_t)n, stdout);
    for (int i = 0; i < 3; i++) {
        size_t size = (size_t)http_size(i);
        uint8_t *p = malloc(size + 1);
        if (!p) return 2;
        http_take(i, (Bytes){p, size});
        fwrite(p, 1, size, stdout);
        free(p);
    }
    http_close();
    curl_slist_free_all(route);
    return 0;
}
