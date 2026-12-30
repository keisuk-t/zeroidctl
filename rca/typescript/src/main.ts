#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { createPrivateKey } from "node:crypto";
import { parseArgs } from "node:util";
import { ZeroIDError } from "@highflame/sdk/zeroid";
import { checkEndpoint, CliError, Delegation, targets } from "./delegation.js";
import { admit, loadRoutes, probe } from "./probe.js";

const usage = "zeroidctl -issuer URL -actor URI -actor-key FILE -kubernetes URI -grafana URI [-server URL] [-probe FILE]";

function options() {
  const string = { type: "string" } as const;
  const { values } = parseArgs({
    args: process.argv.slice(2).map(arg => arg.replace(/^-(?=[a-z])/, "--")),
    options: {
      issuer: string, server: string, actor: string, "actor-key": string,
      kubernetes: string, grafana: string, probe: string,
      help: { type: "boolean" }, h: { type: "boolean" },
    },
  });
  if (values.help || values.h) {
    console.log(usage);
    process.exit(0);
  }
  const { issuer, actor, kubernetes, grafana, probe, "actor-key": keyPath } = values;
  if (!issuer || !actor || !keyPath || !kubernetes || !grafana || kubernetes === grafana) {
    throw new CliError(usage);
  }
  const server = (values.server || issuer).replace(/\/+$/, "");
  checkEndpoint(server);
  return { config: { issuer, server, actor, kubernetes, grafana }, keyPath, probe };
}

async function stdinToken() {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 65536) throw new CliError("ServiceAccount token exceeds 64 KiB");
    chunks.push(chunk);
  }
  const assertion = Buffer.concat(chunks).toString().trim();
  if (!assertion || /\s/.test(assertion)) throw new CliError("provide one ServiceAccount token on stdin");
  return assertion;
}

async function run() {
  const { config, keyPath, probe: path } = options();
  const trusted = path ? await loadRoutes(path, config) : undefined;
  // OpenSSL may prefix the first PEM block with PKCS#12 bag attributes.
  const contents = await readFile(keyPath, "utf8");
  const pem = contents.trimStart().match(/^-----BEGIN PRIVATE KEY-----[\s\S]*?^-----END PRIVATE KEY-----/m)?.[0];
  if (!pem || createPrivateKey(pem).asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new CliError("expected PKCS#8 P-256 actor key");
  }
  const delegation = new Delegation(config, pem);
  const { root, parent } = await delegation.authenticate(await stdinToken());
  const request = trusted && admit(trusted, root);
  const children = [];
  for (const target of targets(config)) {
    const child = await delegation.exchange(parent, root, target);
    children.push({ target, child });
  }
  const results = [];
  for (const { target, child } of children) {
    results.push({
      requester: child.sub, actor: config.actor, ...target,
      expiresAt: new Date(child.exp * 1000).toISOString().replace(".000Z", "Z"),
      probe: request && await probe(request, request.id, child, target.audience),
    });
  }
  console.log(JSON.stringify(results));
}

// The ZeroID SDK uses global fetch. Never forward assertions or MCP headers on redirects.
const directFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  // Keep the deadline active while reading the body, even after SDK timers stop.
  const deadline = AbortSignal.timeout(15000);
  const signal = init?.signal ? AbortSignal.any([init.signal, deadline]) : deadline;
  return directFetch(input, { ...init, redirect: "error", signal });
};

run().catch(error => {
  // SDK errors may contain server response bodies. Only expose known safe details.
  if (error instanceof CliError) console.error(error.message);
  else if (error instanceof ZeroIDError && error.status) console.error("ZeroID HTTP", error.status);
  else console.error("RCA verification failed. Check arguments, credentials and configuration.");
  process.exitCode = 1;
});
