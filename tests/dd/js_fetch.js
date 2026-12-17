  // Test entry inside the pinned DD closure. Exercise fetch, waitForFetch
  // and __dd_transfer unchanged. Only JSON observations cross back.
  const pendingTests = new Map();
  hooks.__probe = async (id, path) => {
    const ctl = new AbortController();
    pendingTests.set(id, ctl);
    try {
      const response = await fetch("https://fixture.test:8443/" + path, {
        method: "POST", headers: {"X-Test": "goose"}, body: "a\x00b", signal: ctl.signal,
      });
      const bytes = new Uint8Array(await response.arrayBuffer());
      bridge(90, JSON.stringify({id, status: response.status, url: response.url,
        value: response.headers.get("x-result"), encoding: response.headers.get("content-encoding"),
        length: response.headers.get("content-length"), bytes: Array.from(bytes)}), "", "", "");
    } catch (e) {
      bridge(90, JSON.stringify({id, error: String(e.message || e), aborted: ctl.signal.aborted}), "", "", "");
    } finally {
      pendingTests.delete(id);
    }
  };
  hooks.__cancel = id => pendingTests.get(id).abort();
