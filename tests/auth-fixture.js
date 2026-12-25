import { WorkerEntrypoint } from "cloudflare:workers";

export class AuthService extends WorkerEntrypoint {
  async verifySession(input) {
    if (input.clientId !== "acg-nav" || input.clientSecret !== this.env.APP_SECRET) {
      return { ok: false, error: { code: "invalid_client", message: "invalid_client" } };
    }
    if (input.sessionToken !== this.env.SESSION_TOKEN) {
      return { ok: false, error: { code: "unauthenticated", message: "unauthenticated" } };
    }
    return {
      ok: true,
      data: {
        user: {
          id: "local-id",
          username: "local-admin",
          displayName: "Local admin",
          avatar: null,
          appId: "acg-nav",
          role: "admin",
          permissions: ["links.manage"],
          sessionExpiresAt: Math.floor(Date.now() / 1000) + 3600,
        },
      },
    };
  }
}

export default { fetch() { return new Response("Test auth service"); } };
