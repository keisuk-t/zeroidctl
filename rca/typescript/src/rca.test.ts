import assert from "node:assert/strict";
import test from "node:test";
import { checkChild, checkEndpoint, targets, type Claims } from "./delegation.js";
import { admit, probe } from "./probe.js";

const binding = {
  requester: "team-a",
  clientId: "https://cluster.example#system:serviceaccount:team-a:requester",
  namespace: "team-a",
  orgId: 2,
  kubernetesTokenFile: "/unused/kubernetes",
  grafanaTokenFile: "/unused/grafana",
};
const routes = {
  server: "https://zeroid.example",
  issuer: "https://zeroid.example",
  actor: "rca",
  kubernetes: "https://kubernetes.example/mcp",
  grafana: "https://grafana.example/mcp",
  bindings: [binding],
};
const [kubernetes, grafana] = targets(routes);
const root: Claims = {
  sub: binding.requester, client_id: binding.clientId, iss: routes.issuer,
  mission_id: "mission-a", exp: Math.floor(Date.now() / 1000) + 600,
  aud: [kubernetes.audience, grafana.audience], scope: [kubernetes.scope, grafana.scope],
};
const child: Claims = {
  ...root, act: { sub: routes.actor }, aud: [kubernetes.audience], scope: [kubernetes.scope],
};

test("delegation must narrow the same request to one MCP read scope", () => {
  checkChild(root, child, routes.actor, kubernetes);
  for (const change of [
    { sub: "team-b" }, { act: { sub: "other" } }, { mission_id: "mission-b" },
    { iss: "other" }, { exp: 0 }, { exp: root.exp + 1 },
    { aud: root.aud }, { aud: [grafana.audience] }, { scope: root.scope },
    { scope: ["kubernetes:write"] }, { scope: [grafana.scope] },
  ]) {
    assert.throws(() => checkChild(root, { ...child, ...change }, routes.actor, kubernetes),
      /unexpected delegated claims/);
  }
});

test("require a unique binding matching requester, ServiceAccount and namespace", () => {
  assert.equal(admit(routes, root).binding.orgId, 2);
  for (const bindings of [
    [], [binding, { ...binding, orgId: 3 }], [{ ...binding, namespace: "team-b" }],
    [{ ...binding, requester: "team-b" }], [{ ...binding, clientId: "other" }],
  ]) {
    assert.throws(() => admit({ ...routes, bindings }, root), /requester binding/);
  }
});

test("reject mixed requests and MCPs before opening credential files", async () => {
  const request = admit(routes, root);
  const other = admit(routes, root);
  await assert.rejects(probe(request, other.id, child, routes.kubernetes), /invalid RCA/);
  await assert.rejects(probe(request, request.id, child, routes.grafana), /delegated claims/);
  await assert.rejects(probe(request, request.id, child, "https://other.example"), /invalid RCA/);
});

test("require HTTPS outside loopback and reject URL credentials", () => {
  checkEndpoint(routes.server);
  checkEndpoint("http://127.0.0.1:8080");
  for (const endpoint of ["http://remote.example", "https://user@host", "https://host/?query"]) {
    assert.throws(() => checkEndpoint(endpoint));
  }
});
