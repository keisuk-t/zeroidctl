import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { z } from "zod";
import { checkChild, checkEndpoint, CliError, targets, type Claims, type Config } from "./delegation.js";

const nonempty = z.string().min(1);
const binding = z.object({
  requester: nonempty,
  clientId: nonempty,
  namespace: nonempty,
  orgId: z.number().int().positive(),
  kubernetesTokenFile: nonempty,
  grafanaTokenFile: nonempty,
});

const routes = z.object({
  server: nonempty,
  issuer: nonempty,
  actor: nonempty,
  kubernetes: nonempty,
  grafana: nonempty,
  bindings: z.array(binding),
});

type Routes = z.infer<typeof routes>;

export async function loadRoutes(path: string, config: Config) {
  const trusted = routes.parse(JSON.parse(await readFile(path, "utf8")));
  checkEndpoint(trusted.kubernetes);
  checkEndpoint(trusted.grafana);
  if (trusted.server !== config.server || trusted.issuer !== config.issuer ||
      trusted.actor !== config.actor || trusted.kubernetes !== config.kubernetes ||
      trusted.grafana !== config.grafana) {
    throw new CliError("untrusted target");
  }
  return trusted;
}

export function admit(trusted: Routes, root: Claims) {
  const matches = trusted.bindings.filter(b => b.requester === root.sub && b.clientId === root.client_id);
  const subject = /^[^#]+#system:serviceaccount:([^:]+):[^:]+$/.exec(root.client_id ?? "");
  if (matches.length !== 1 || subject?.[1] !== matches[0].namespace) {
    throw new CliError("missing, ambiguous or mismatched requester binding");
  }
  return { id: randomUUID(), root, binding: matches[0], trusted };
}

type Admission = ReturnType<typeof admit>;

export async function probe(request: Admission, id: string, child: Claims, endpoint: string) {
  const { root, binding, trusted } = request;
  const target = targets(trusted).find(t => t.audience === endpoint);
  if (id !== request.id || !target) throw new CliError("invalid RCA request or target");
  checkChild(root, child, trusted.actor, target);

  const kubernetes = endpoint === trusted.kubernetes;
  const path = kubernetes ? binding.kubernetesTokenFile : binding.grafanaTokenFile;
  const token = (await readFile(path, "utf8")).trim();
  if (!token || /\s/.test(token)) throw new CliError("invalid MCP credential");

  const headers = new Headers();
  if (kubernetes) {
    headers.set("Authorization", "Bearer " + token);
  } else {
    headers.set("X-Grafana-Service-Account-Token", token);
    headers.set("X-Grafana-Org-Id", String(binding.orgId));
  }
  const tool = kubernetes ? "pods_list_in_namespace" : "search_folders";
  const args = kubernetes ? { namespace: binding.namespace, limit: 1 } : { query: "" };
  const remaining = child.exp * 1000 - Date.now();
  if (remaining <= 0) throw new CliError("expired delegation");
  const signal = AbortSignal.timeout(Math.min(20000, remaining));
  const transport = new StreamableHTTPClientTransport(new URL(endpoint), {
    requestInit: { headers, redirect: "error" },
    fetch: (url, init) => fetch(url, {
      ...init,
      signal: init?.signal ? AbortSignal.any([init.signal, signal]) : signal,
    }),
  });
  const client = new Client({ name: "zeroidctl", version: "1" });
  try {
    await client.connect(transport, { signal });
    const response = await client.callTool({ name: tool, arguments: args }, undefined, { signal });
    if (response.isError) throw new CliError("MCP read failed");
  } catch {
    throw new CliError(tool + ": MCP read failed");
  } finally {
    if (transport.sessionId) await transport.terminateSession().catch(() => {});
    await client.close();
  }
  return { requestId: id, tool, ...(kubernetes ? { namespace: binding.namespace } : { orgId: binding.orgId }) };
}
