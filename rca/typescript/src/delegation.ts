import { buildActorAssertion, ZeroIDClient } from "@highflame/sdk/zeroid";
import { decodeJwt } from "jose";
import { z } from "zod";

export class CliError extends Error {}

export interface Config {
  server: string;
  issuer: string;
  actor: string;
  kubernetes: string;
  grafana: string;
}

export function checkEndpoint(address: string) {
  const url = new URL(address);
  const loopback = url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
  if ((!loopback && url.protocol !== "https:") || url.username || url.password || url.search || url.hash) {
    throw new CliError("expected HTTPS URL (HTTP allowed on loopback)");
  }
}

const claims = z.object({
  sub: z.string().min(1),
  iss: z.string(),
  exp: z.number().int(),
  nbf: z.number().optional(),
  aud: z.union([z.string(), z.array(z.string())]).transform(value =>
    typeof value === "string" ? [value] : value),
  scope: z.string().transform(value => value.trim().split(/\s+/)),
  mission_id: z.string().min(1),
  client_auth: z.string().optional(),
  client_id: z.string().optional(),
  act: z.object({ sub: z.string() }).optional(),
});

export type Claims = z.infer<typeof claims>;

async function verify(client: ZeroIDClient, token: string, issuer: string, audience: string[]) {
  // The SDK verifies the signature, expiry and audience. Its identity view
  // omits mission_id and client_auth, so read these from the same signed JWT.
  await client.tokens.verify(token, audience);
  const result = claims.parse(decodeJwt(token));
  if (result.iss !== issuer || (result.nbf !== undefined && result.nbf > Date.now() / 1000)) {
    throw new CliError("invalid ZeroID issuer or validity period");
  }
  return result;
}

export function targets(c: Config) {
  return [
    { audience: c.kubernetes, scope: "kubernetes:read" },
    { audience: c.grafana, scope: "grafana:read" },
  ];
}

export type Target = ReturnType<typeof targets>[number];

export function checkChild(root: Claims, child: Claims, actor: string, target: Target) {
  if (child.iss !== root.iss || child.sub !== root.sub || child.act?.sub !== actor ||
      child.mission_id !== root.mission_id || child.exp > root.exp || child.exp <= Date.now() / 1000 ||
      child.aud.length !== 1 || child.aud[0] !== target.audience ||
      child.scope.length !== 1 || child.scope[0] !== target.scope) {
    throw new CliError("unexpected delegated claims");
  }
}

export class Delegation {
  private readonly client: ZeroIDClient;

  constructor(private readonly config: Config, private readonly privateKeyPem: string) {
    this.client = new ZeroIDClient({ baseUrl: config.server, timeout: 15000, maxRetries: 0 });
  }

  async authenticate(assertion: string) {
    const requested = targets(this.config);
    const resources = requested.map(t => t.audience);
    const scopes = requested.map(t => t.scope);
    const token = await this.client.tokens.issueFederated(assertion, {
      scope: scopes.join(" "),
      // @ts-expect-error SDK 1.2 types only one URI, but forwards the RFC 8707 array unchanged.
      resource: resources,
    });
    const root = await verify(this.client, token.access_token, this.config.issuer, resources);
    if (root.client_auth !== "federated_assertion" || root.aud.length !== 2 ||
        !resources.every(r => root.aud.includes(r)) || root.scope.length !== 2 ||
        !scopes.every(s => root.scope.includes(s))) {
      throw new CliError("unexpected requester authentication, audience or scope");
    }
    return { root, parent: token.access_token };
  }

  async exchange(parent: string, root: Claims, target: Target) {
    const assertion = await buildActorAssertion({
      wimseUri: this.config.actor,
      audience: this.config.issuer,
      privateKeyPem: this.privateKeyPem,
      ttlSeconds: 60,
    });
    const token = await this.client.tokens.delegate({
      subject_token: parent,
      actor_token: assertion,
      resource: target.audience,
      scope: target.scope,
    });
    const child = await verify(this.client, token.access_token, this.config.issuer, [target.audience]);
    checkChild(root, child, this.config.actor, target);
    return child;
  }
}
