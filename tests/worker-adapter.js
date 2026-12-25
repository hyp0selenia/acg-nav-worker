import app from "../src/index.js";

// Miniflare's HTTP proxy substitutes its loopback Host and Fetch Mode.
// Restore the simulated public origin and navigation mode in tests only.
export default {
  fetch(request, env) {
    const restored = new Request(request);
    restored.headers.set("host", new URL(request.url).host);
    if (request.headers.has("x-test-fetch-mode")) {
      restored.headers.set("sec-fetch-mode", request.headers.get("x-test-fetch-mode"));
    }
    return app.fetch(restored, env);
  },
};
