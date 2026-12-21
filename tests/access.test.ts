import { createLocalJWKSet, exportJWK, generateKeyPair, type JWTVerifyGetKey, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { accessEmail, accessRequired } from "../src/lib/access";

/**
 * The back office trusts nothing but a token Cloudflare Access signed for its
 * own application. These check the refusals, and that a real one is read.
 */

const env = { ACCESS_TEAM_DOMAIN: "team-test.cloudflareaccess.com", ACCESS_AUD: "aud-test" };

async function signedToken(
  claims: Record<string, unknown>,
  aud = env.ACCESS_AUD,
): Promise<{ token: string; keys: JWTVerifyGetKey }> {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256", use: "sig" };
  const token = await new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer(`https://${env.ACCESS_TEAM_DOMAIN}`)
    .setAudience(aud)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);
  return { token, keys: createLocalJWKSet({ keys: [jwk] }) };
}

describe("Cloudflare Access", () => {
  it("is required only when switched on", () => {
    expect(accessRequired({ ACCESS_REQUIRED: "on" })).toBe(true);
    expect(accessRequired({ ACCESS_REQUIRED: "off" })).toBe(false);
    expect(accessRequired({})).toBe(false);
  });

  it("trusts nobody without the team and audience configured", async () => {
    const headers = new Headers({ "Cf-Access-Jwt-Assertion": "x.y.z" });
    expect(await accessEmail(headers, {})).toBeNull();
  });

  it("ignores the plain email header", async () => {
    const headers = new Headers({ "Cf-Access-Authenticated-User-Email": "alexis@macawly.dev" });
    expect(await accessEmail(headers, env)).toBeNull();
  });

  it("refuses a malformed token", async () => {
    const headers = new Headers({ "Cf-Access-Jwt-Assertion": "not-a-jwt" });
    expect(await accessEmail(headers, env)).toBeNull();
  });

  it("reads the email of a token signed for this application", async () => {
    const { token, keys } = await signedToken({ email: "Alexis@Macawly.dev" });
    const headers = new Headers({ "Cf-Access-Jwt-Assertion": token });
    expect(await accessEmail(headers, env, keys)).toBe("alexis@macawly.dev");
  });

  it("refuses a token signed for another application", async () => {
    const { token, keys } = await signedToken({ email: "alexis@macawly.dev" }, "other-app");
    const headers = new Headers({ "Cf-Access-Jwt-Assertion": token });
    expect(await accessEmail(headers, env, keys)).toBeNull();
  });
});
