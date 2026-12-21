/**
 * Cloudflare Access for the back office (Alexis, 2026-12-20). Access stands in
 * front of admin.coverr.live and adds a signed token, Cf-Access-Jwt-Assertion,
 * to every request it lets through. Its signature, issuer, audience and expiry
 * are checked before the email inside is trusted; the plain
 * Cf-Access-Authenticated-User-Email header never is.
 */
import { createRemoteJWKSet, type JWTVerifyGetKey, jwtVerify } from "jose";

type AccessEnv = { ACCESS_TEAM_DOMAIN?: string; ACCESS_AUD?: string; ACCESS_REQUIRED?: string };

const keySets = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function keysFor(team: string) {
  let keys = keySets.get(team);
  if (!keys) {
    keys = createRemoteJWKSet(new URL(`https://${team}/cdn-cgi/access/certs`));
    keySets.set(team, keys);
  }
  return keys;
}

export const accessRequired = (env: AccessEnv): boolean => env.ACCESS_REQUIRED === "on";

/** The email Access verified for this request, lowercased, or null. */
export async function accessEmail(
  headers: Headers,
  env: AccessEnv,
  keys?: JWTVerifyGetKey,
): Promise<string | null> {
  const team = env.ACCESS_TEAM_DOMAIN;
  const aud = env.ACCESS_AUD;
  if (!team || !aud) return null;
  const token =
    headers.get("Cf-Access-Jwt-Assertion") ??
    /(?:^|;\s*)CF_Authorization=([^;]+)/.exec(headers.get("Cookie") ?? "")?.[1];
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, keys ?? keysFor(team), {
      issuer: `https://${team}`,
      audience: aud,
      algorithms: ["RS256"],
      clockTolerance: 30,
    });
    const email = String(payload.email ?? "")
      .trim()
      .toLowerCase();
    return email || null;
  } catch {
    return null;
  }
}
