import { describe, expect, it } from "bun:test";
import { createIdentityApp } from "./app";
import type { JwtSigner } from "./jwt/signer";
import { MemoryIdentityRepository } from "./repository/memory-identity-repository";
import { hashToken, pkceChallenge } from "./security/crypto";
import { MemoryIdentityTransientStore } from "./store/memory-transient-store";

const signer: JwtSigner = {
  activeKey: async () => ({ version: 1, kid: "access-token:v1" }),
  sign: async () => "signature",
  jwks: async () => ({
    keys: [
      {
        kty: "EC",
        crv: "P-256",
        x: "x",
        y: "y",
        kid: "access-token:v1",
        alg: "ES256",
        use: "sig",
      },
    ],
  }),
};

const app = createIdentityApp({
  signer,
  repository: new MemoryIdentityRepository(),
  store: new MemoryIdentityTransientStore(),
  config: {
    issuer: "https://auth.example.test",
    port: 3001,
    accessTokenTtlSeconds: 600,
    idTokenTtlSeconds: 600,
    authorizationCodeTtlSeconds: 90,
    deviceCodeTtlSeconds: 600,
    refreshTokenTtlSeconds: 2_592_000,
    browserSessionTtlSeconds: 28_800,
    authenticationChallengeTtlSeconds: 300,
    vault: {
      address: "https://vault.example.test",
      transitMount: "sso-jwt",
      transitKey: "access-token",
      keyMetadataCacheSeconds: 30,
    },
  },
});

describe("Identity service discovery", () => {
  it("publishes OAuth metadata with PKCE and Device Grant", async () => {
    const response = await app.handle(
      new Request(
        "https://auth.example.test/.well-known/oauth-authorization-server",
      ),
    );
    const metadata = (await response.json()) as {
      issuer: string;
      code_challenge_methods_supported: string[];
      grant_types_supported: string[];
      jwks_uri: string;
    };

    expect(response.status).toBe(200);
    expect(metadata.issuer).toBe("https://auth.example.test");
    expect(metadata.code_challenge_methods_supported).toEqual(["S256"]);
    expect(metadata.grant_types_supported).toContain(
      "urn:ietf:params:oauth:grant-type:device_code",
    );
    expect(metadata.jwks_uri).toBe(
      "https://auth.example.test/.well-known/jwks.json",
    );
  });

  it("publishes JWKS with a bounded public cache", async () => {
    const response = await app.handle(
      new Request("https://auth.example.test/.well-known/jwks.json"),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("public, max-age=30");
    const body = (await response.json()) as { keys: Array<{ kid: string }> };
    expect(body.keys[0]?.kid).toBe("access-token:v1");
  });

  it("publishes OIDC signing metadata and Prometheus metrics", async () => {
    const discovery = await app.handle(
      new Request("https://auth.example.test/.well-known/openid-configuration"),
    );
    const metadata = await discovery.json() as {
      subject_types_supported: string[];
      id_token_signing_alg_values_supported: string[];
    };
    expect(metadata.subject_types_supported).toEqual(["public"]);
    expect(metadata.id_token_signing_alg_values_supported).toEqual(["ES256"]);

    const metrics = await app.handle(new Request("https://auth.example.test/metrics"));
    expect(metrics.status).toBe(200);
    expect(metrics.headers.get("content-type")).toContain("text/plain");
    expect(await metrics.text()).toContain("identity_vault_sign_failures_total");
  });
});

describe("OAuth authorize portal redirect", () => {
  const challenge = pkceChallenge("a".repeat(43));

  function createPortalApp() {
    const repository = new MemoryIdentityRepository();
    repository.clients.set("x-webapp", {
      id: "x-webapp",
      name: "X Webapp",
      type: "public",
      clientSecretHash: null,
      redirectUris: ["https://x.example.test/oauth/callback"],
      allowedResources: ["urn:bun-sso:business-api"],
      allowedScopes: ["openid", "profile", "finance:read"],
      status: "ACTIVE",
    });
    const portalApp = createIdentityApp({
      signer,
      repository,
      store: new MemoryIdentityTransientStore(),
      config: {
        issuer: "https://auth.example.test",
        portalUrl: "https://portal.example.test",
        port: 3001,
        accessTokenTtlSeconds: 600,
        idTokenTtlSeconds: 600,
        authorizationCodeTtlSeconds: 90,
        deviceCodeTtlSeconds: 600,
        refreshTokenTtlSeconds: 2_592_000,
        browserSessionTtlSeconds: 28_800,
        authenticationChallengeTtlSeconds: 300,
        vault: {
          address: "https://vault.example.test",
          transitMount: "sso-jwt",
          transitKey: "access-token",
          keyMetadataCacheSeconds: 30,
        },
      },
    });
    return { repository, portalApp };
  }

  it("redirects unauthenticated browser requests to the configured portal with validated OAuth params", async () => {
    const { portalApp } = createPortalApp();
    const url = new URL("https://auth.example.test/oauth/authorize");
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", "x-webapp");
    url.searchParams.set("redirect_uri", "https://x.example.test/oauth/callback");
    url.searchParams.set("scope", "openid profile finance:read");
    url.searchParams.set("resource", "urn:bun-sso:business-api");
    url.searchParams.set("state", "state-123");
    url.searchParams.set("nonce", "nonce-456");
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");

    const response = await portalApp.handle(new Request(url, {
      headers: { accept: "text/html" },
    }));
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location")!);
    expect(location.origin).toBe("https://portal.example.test");
    expect(location.searchParams.get("client_id")).toBe("x-webapp");
    expect(location.searchParams.get("redirect_uri")).toBe("https://x.example.test/oauth/callback");
    expect(location.searchParams.get("state")).toBe("state-123");
    expect(location.searchParams.get("code_challenge")).toBe(challenge);
  });

  it("rejects unregistered redirect_uri before redirecting to the portal", async () => {
    const { portalApp } = createPortalApp();
    const url = new URL("https://auth.example.test/oauth/authorize");
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", "x-webapp");
    url.searchParams.set("redirect_uri", "https://evil.example.test/oauth/callback");
    url.searchParams.set("scope", "openid");
    url.searchParams.set("resource", "urn:bun-sso:business-api");
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");

    const response = await portalApp.handle(new Request(url, {
      headers: { accept: "text/html" },
    }));
    expect(response.status).toBe(400);
  });

  it("redirects authenticated sessions without approval to the portal, while keeping JSON 401 for JSON clients", async () => {
    const { repository, portalApp } = createPortalApp();
    repository.users.set("user-1", { id: "user-1", displayName: "Alice", status: "ACTIVE" });
    await repository.createBrowserSession({
      tokenHash: hashToken("session-no-approval"),
      userId: "user-1",
      authenticationMethod: "device_signature",
      authenticatedAt: new Date(),
      expiresAt: new Date(Date.now() + 3_600_000),
    });

    const url = new URL("https://auth.example.test/oauth/authorize");
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", "x-webapp");
    url.searchParams.set("redirect_uri", "https://x.example.test/oauth/callback");
    url.searchParams.set("scope", "openid finance:read");
    url.searchParams.set("resource", "urn:bun-sso:business-api");
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");

    const jsonResponse = await portalApp.handle(new Request(url, {
      headers: { accept: "application/json" },
    }));
    expect(jsonResponse.status).toBe(401);

    const browserResponse = await portalApp.handle(new Request(url, {
      headers: {
        accept: "text/html",
        cookie: "__Host-sso_session=session-no-approval",
      },
    }));
    expect(browserResponse.status).toBe(302);
    expect(new URL(browserResponse.headers.get("location")!).origin).toBe("https://portal.example.test");
  });

  it("supports prompt=login and revokes SSO browser session on /oauth/logout with origin validation", async () => {
    const { repository, portalApp } = createPortalApp();
    repository.users.set("user-1", { id: "user-1", displayName: "Alice", status: "ACTIVE" });
    await repository.createBrowserSession({
      tokenHash: hashToken("active-sso-session"),
      userId: "user-1",
      authenticationMethod: "admin_approved_device",
      authenticatedAt: new Date(),
      expiresAt: new Date(Date.now() + 3_600_000),
    });

    const authUrl = new URL("https://auth.example.test/oauth/authorize");
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", "x-webapp");
    authUrl.searchParams.set("redirect_uri", "https://x.example.test/oauth/callback");
    authUrl.searchParams.set("scope", "openid");
    authUrl.searchParams.set("resource", "urn:bun-sso:business-api");
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("prompt", "login");

    const promptResponse = await portalApp.handle(new Request(authUrl, {
      headers: { accept: "text/html", cookie: "__Host-sso_session=active-sso-session" },
    }));
    expect(promptResponse.status).toBe(302);
    expect(new URL(promptResponse.headers.get("location")!).origin).toBe("https://portal.example.test");

    const badLogout = await portalApp.handle(new Request(
      "https://auth.example.test/oauth/logout?client_id=x-webapp&post_logout_redirect_uri=https%3A%2F%2Fevil.example.test%2Flogin",
      { headers: { cookie: "__Host-sso_session=active-sso-session" } },
    ));
    expect(badLogout.status).toBe(400);

    const imgCsrfLogout = await portalApp.handle(new Request(
      "https://auth.example.test/oauth/logout?client_id=x-webapp&post_logout_redirect_uri=https%3A%2F%2Fx.example.test%2Flogin",
      { headers: { cookie: "__Host-sso_session=active-sso-session", "sec-fetch-dest": "image", "sec-fetch-mode": "no-cors" } },
    ));
    expect(imgCsrfLogout.status).toBe(403);

    const formDeviceApprove = await portalApp.handle(new Request(
      "https://auth.example.test/device/approve",
      {
        method: "POST",
        headers: {
          cookie: "__Host-sso_session=active-sso-session",
          origin: "https://auth.example.test",
          "content-type": "application/x-www-form-urlencoded",
        },
        body: "user_code=ABCD-1234",
      },
    ));
    expect(formDeviceApprove.status).toBe(415);

    const logoutResponse = await portalApp.handle(new Request(
      "https://auth.example.test/oauth/logout?client_id=x-webapp&post_logout_redirect_uri=https%3A%2F%2Fx.example.test%2Flogin",
      { headers: { cookie: "__Host-sso_session=active-sso-session" } },
    ));
    expect(logoutResponse.status).toBe(302);
    expect(logoutResponse.headers.get("location")).toBe("https://x.example.test/login");
    expect(logoutResponse.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(await repository.findBrowserSession(hashToken("active-sso-session"), new Date())).toBeNull();
  });
});

