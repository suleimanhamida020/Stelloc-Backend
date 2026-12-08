import assert from "node:assert/strict";
import test from "node:test";

import { buildApp } from "./app.js";
import { AccessControl } from "./access-control.js";
import { ApprovalAuthorizationService } from "./approval-authorization.js";
import type { AppConfig } from "./config.js";
import { OrganizationRepository } from "./organizations.js";
import { OrganizationAdministrationService } from "./organization-administration.js";
import { OperationalMonitor, type OperationalAlert } from "./operations.js";
import { InMemoryVaultAuditStore } from "./vault-audit.js";

const testOrganizationId = "9a86f1b9-71b8-4e1f-b50d-3fd2d7310c54";
const testMemberId = "5e84b3b3-7345-49d2-bd65-4712e0f165aa";
const authorizedHeaders = {
  authorization: "Bearer default-test-token",
  "x-stelloc-organization-id": testOrganizationId,
};

const config: AppConfig = {
  NODE_ENV: "test",
  STELLOC_ACCESS_TOKENS: JSON.stringify([
    {
      token: "default-test-token",
      organizationId: testOrganizationId,
      memberId: testMemberId,
    },
  ]),
  HOST: "127.0.0.1",
  PORT: 3000,
  LOG_LEVEL: "fatal",
  STELLOC_NETWORK_MODE: "testnet",
  STELLAR_RPC_URL: "https://soroban-testnet.stellar.org",
  STELLAR_NETWORK_PASSPHRASE: "Test SDF Network ; September 2015",
  STELLOC_VAULT_CONTRACT_ID:
    "CDCBXLMB3SEFBLAOVKCFTLXV53A2MAUDD2WQ2SHLLN5WMAY4ARRPBPRF",
  STELLOC_EVENT_START_LEDGER: 1,
};

test("reports service health", async (t) => {
  const app = buildApp(config);
  t.after(() => app.close());
  const response = await app.inject({ method: "GET", url: "/health" });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    status: "ok",
    service: "stelloc-backend",
    environment: "test",
  });
});

test("publishes a privacy-safe Testnet policy summary", async (t) => {
  const app = buildApp(config);
  t.after(() => app.close());
  const response = await app.inject({ method: "GET", url: "/policy" });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    networkMode: "testnet",
    mainnetEnabled: false,
    status: "unapproved",
    custodyModel: "non-custodial",
    jurisdictions: [],
    organizationTypes: [],
    supportedTokenContractIds: [],
    recordRetentionDays: null,
    termsUrl: null,
    privacyUrl: null,
  });
  const release = await app.inject({ method: "GET", url: "/release" });
  assert.deepEqual(release.json(), {
    status: "NO_GO",
    releaseId: null,
    approved: false,
  });
});

test("rejects untrusted browser origins and rate limits protected API calls", async (t) => {
  const app = buildApp({
    ...config,
    STELLOC_ALLOWED_ORIGINS: "https://app.stelloc.example",
    STELLOC_RATE_LIMIT_MAX: 1,
  });
  t.after(() => app.close());

  const forbidden = await app.inject({
    method: "GET",
    url: "/health",
    headers: { origin: "https://untrusted.example" },
  });
  assert.equal(forbidden.statusCode, 403);
  assert.equal(forbidden.json().error.code, "ORIGIN_FORBIDDEN");

  const preflight = await app.inject({
    method: "OPTIONS",
    url: "/v1/vault/transactions",
    headers: {
      origin: "https://app.stelloc.example",
      "access-control-request-method": "POST",
      "access-control-request-headers": "authorization,content-type",
    },
  });
  assert.equal(preflight.statusCode, 204);
  assert.equal(
    preflight.headers["access-control-allow-origin"],
    "https://app.stelloc.example",
  );
  assert.equal(
    preflight.headers["access-control-allow-methods"],
    "GET, POST, PATCH, DELETE, OPTIONS",
  );

  const first = await app.inject({
    method: "POST",
    url: "/v1/audit/index",
    headers: authorizedHeaders,
  });
  const second = await app.inject({
    method: "POST",
    url: "/v1/audit/index",
    headers: authorizedHeaders,
  });
  assert.equal(first.statusCode, 503);
  assert.equal(second.statusCode, 429);
});

test("reports readiness and fails closed when its dependency is unavailable", async (t) => {
  const ready = buildApp(config, { readiness: async () => undefined });
  const unavailable = buildApp(config, {
    readiness: async () => Promise.reject(new Error("database unavailable")),
  });
  t.after(() => Promise.all([ready.close(), unavailable.close()]));
  assert.equal(
    (await ready.inject({ method: "GET", url: "/ready" })).statusCode,
    200,
  );
  assert.equal(
    (await unavailable.inject({ method: "GET", url: "/ready" })).statusCode,
    503,
  );
});

test("protects Prometheus metrics and reports database readiness alerts", async (t) => {
  const alerts: OperationalAlert[] = [];
  const monitor = new OperationalMonitor({
    alertSink: async (alert) => {
      alerts.push(alert);
    },
  });
  const app = buildApp(
    {
      ...config,
      STELLOC_METRICS_TOKEN: "a-secure-monitoring-token-with-32-characters",
    },
    {
      operationalMonitor: monitor,
      readiness: async () => Promise.reject(new Error("database unavailable")),
    },
  );
  t.after(() => app.close());

  await app.inject({ method: "GET", url: "/ready" });
  const anonymous = await app.inject({ method: "GET", url: "/metrics" });
  const authorized = await app.inject({
    method: "GET",
    url: "/metrics",
    headers: {
      authorization: "Bearer a-secure-monitoring-token-with-32-characters",
    },
  });

  assert.equal(anonymous.statusCode, 401);
  assert.equal(authorized.statusCode, 200);
  assert.match(authorized.headers["content-type"]!, /text\/plain/);
  assert.match(
    authorized.body,
    /stelloc_dependency_failures_total\{dependency="database",operation="readiness"\} 1/,
  );
  assert.equal(alerts[0]?.dependency, "database");
});

test("returns a structured error for an unknown route", async (t) => {
  const app = buildApp(config);
  t.after(() => app.close());
  const response = await app.inject({ method: "GET", url: "/unknown" });
  assert.equal(response.statusCode, 404);
  assert.equal(response.json().error.code, "NOT_FOUND");
  assert.equal(typeof response.json().error.requestId, "string");
});

test("requires a tenant-scoped bearer token for protected routes", async (t) => {
  const secured = {
    ...config,
    STELLOC_ACCESS_TOKENS: JSON.stringify([
      {
        token: "test-token",
        organizationId: "9a86f1b9-71b8-4e1f-b50d-3fd2d7310c54",
        memberId: "5e84b3b3-7345-49d2-bd65-4712e0f165aa",
      },
    ]),
  };
  const app = buildApp(secured, { accessControl: new AccessControl(secured) });
  t.after(() => app.close());
  const anonymous = await app.inject({
    method: "POST",
    url: "/v1/audit/index",
  });
  const crossTenant = await app.inject({
    method: "POST",
    url: "/v1/audit/index",
    headers: {
      authorization: "Bearer test-token",
      "x-stelloc-organization-id": "bd6de650-1a1f-4bfe-9d38-91d3a4767de3",
    },
  });
  assert.equal(anonymous.statusCode, 401);
  assert.equal(crossTenant.statusCode, 403);
});

test("only an organization administrator can add a tenant member", async (t) => {
  const organizationId = "9a86f1b9-71b8-4e1f-b50d-3fd2d7310c54";
  const adminId = "5e84b3b3-7345-49d2-bd65-4712e0f165aa";
  const repository = new OrganizationRepository();
  repository.addOrganization({ id: organizationId, name: "Example" });
  repository.addMember({
    id: adminId,
    organizationId,
    stellarAddress: "GADMIN",
    displayName: "Admin",
  });
  repository.grantRole(adminId, "organization_admin");
  const secured = {
    ...config,
    STELLOC_ACCESS_TOKENS: JSON.stringify([
      { token: "admin-token", organizationId, memberId: adminId },
    ]),
  };
  const app = buildApp(secured, {
    accessControl: new AccessControl(secured),
    organizationAdministration: new OrganizationAdministrationService(
      repository,
    ),
  });
  t.after(() => app.close());
  const response = await app.inject({
    method: "POST",
    url: "/v1/organization/members",
    headers: {
      authorization: "Bearer admin-token",
      "x-stelloc-organization-id": organizationId,
    },
    payload: {
      id: "ad3e26cf-e70b-4ec3-8c21-c863f9c26f58",
      stellarAddress: "GAPPROVER",
      displayName: "Approver",
    },
  });
  assert.equal(response.statusCode, 201);
});

test("the API forbids a requester from authorizing their own payment", async (t) => {
  const organizationId = "9a86f1b9-71b8-4e1f-b50d-3fd2d7310c54";
  const requesterMemberId = "5e84b3b3-7345-49d2-bd65-4712e0f165aa";
  const repository = new OrganizationRepository();
  repository.addOrganization({
    id: organizationId,
    name: "Example Foundation",
  });
  repository.addMember({
    id: requesterMemberId,
    organizationId,
    stellarAddress: "GREQUESTER",
    displayName: "Requester",
  });
  repository.grantRole(requesterMemberId, "requester");
  const app = buildApp(config, {
    approvalAuthorization: new ApprovalAuthorizationService(repository),
  });
  t.after(() => app.close());

  const response = await app.inject({
    method: "POST",
    url: "/v1/payment-approvals/authorize",
    headers: authorizedHeaders,
    payload: {
      organizationId,
      vaultContractId:
        "CDCBXLMB3SEFBLAOVKCFTLXV53A2MAUDD2WQ2SHLLN5WMAY4ARRPBPRF",
      allocationId: "1",
      requesterMemberId,
      approverMemberId: requesterMemberId,
    },
  });

  assert.equal(response.statusCode, 403);
  assert.equal(response.json().error.code, "SELF_APPROVAL_FORBIDDEN");
});

test("the API rejects private key fields in vault transaction input", async (t) => {
  const app = buildApp(config);
  t.after(() => app.close());

  const response = await app.inject({
    method: "POST",
    url: "/v1/vault/transactions",
    headers: authorizedHeaders,
    payload: {
      action: "approve-payment",
      sourceAccount: "GB6EJKARUFK3MOVF76LFGPM26TZVH5T5AAXK6Q2PHTZADLHRCB74D5HJ",
      paymentId: "1",
      secretKey: "SENSITIVE_KEY_MUST_NEVER_BE_ACCEPTED",
    },
  });

  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error.code, "INVALID_REQUEST");
});

test("the signed-XDR relay rejects secret key fields", async (t) => {
  const app = buildApp(config);
  t.after(() => app.close());

  const response = await app.inject({
    method: "POST",
    url: "/v1/vault/transactions/submit",
    headers: {
      ...authorizedHeaders,
      "idempotency-key": "a9d8061a-3704-4a5b-9eb5-f84dbe6eb664",
    },
    payload: {
      signedTransactionXdr: "not-a-secret-key",
      secretKey: "SENSITIVE_KEY_MUST_NEVER_BE_ACCEPTED",
    },
  });

  assert.equal(response.statusCode, 400);
  assert.equal(response.json().error.code, "INVALID_REQUEST");
});

test("the API exposes allocation and payment audit histories", async (t) => {
  const store = new InMemoryVaultAuditStore();
  await store.savePage(config.STELLOC_VAULT_CONTRACT_ID, "cursor", [
    {
      eventId: "event-1",
      vaultContractId: config.STELLOC_VAULT_CONTRACT_ID,
      transactionHash: "a".repeat(64),
      ledger: 42,
      ledgerClosedAt: "2026-11-30T00:00:00Z",
      eventType: "PaymentRequested",
      allocationId: "3",
      paymentId: "9",
      payload: { amount: "100" },
    },
  ]);
  const organizations = new OrganizationRepository();
  organizations.addOrganization({ id: testOrganizationId, name: "Tenant A" });
  organizations.addMember({
    id: testMemberId,
    organizationId: testOrganizationId,
    stellarAddress: "GVIEWER",
    displayName: "Auditor",
  });
  organizations.grantRole(testMemberId, "auditor");
  const app = buildApp(config, {
    vaultAuditStore: store,
    organizationStore: organizations,
    vaultTenantAccess: async (organizationId) =>
      organizationId === testOrganizationId,
  });
  t.after(() => app.close());

  const allocation = await app.inject({
    method: "GET",
    url: "/v1/audit/allocations/3",
    headers: authorizedHeaders,
  });
  const payment = await app.inject({
    method: "GET",
    url: "/v1/audit/payments/9",
    headers: authorizedHeaders,
  });

  assert.equal(allocation.statusCode, 200);
  assert.equal(allocation.json().events[0].eventId, "event-1");
  assert.equal(payment.statusCode, 200);
  assert.equal(payment.json().events[0].eventType, "PaymentRequested");
});
test("production health and request errors do not reveal private deployment details", async (t) => {
  const app = buildApp({ ...config, NODE_ENV: "production" });
  t.after(() => app.close());
  const health = await app.inject({ method: "GET", url: "/health" });
  assert.equal(health.statusCode, 200);
  assert.deepEqual(health.json(), { status: "ok", service: "stelloc-backend" });
  assert.equal(health.headers["cache-control"], "no-store");
  assert.match(String(health.headers["strict-transport-security"]), /max-age/);
  const rejected = await app.inject({ method: "GET", url: "/v1/audit/allocations/1" });
  assert.equal(rejected.statusCode, 426);
  assert.equal(rejected.json().error.code, "HTTPS_REQUIRED");
});

test("correlates inbound trace IDs to sanitized route spans", async (t) => {
  const spans: import("./tracing.js").CompletedTrace[] = [];
  const app = buildApp(config, { traceExporter: async (span) => { spans.push(span); } });
  t.after(() => app.close());
  const traceId = "a".repeat(32);
  const response = await app.inject({
    method: "GET",
    url: "/health",
    headers: { traceparent: "00-" + traceId + "-" + "b".repeat(16) + "-01" },
  });
  assert.equal(response.statusCode, 200);
  assert.match(String(response.headers.traceparent), new RegExp("^00-" + traceId));
  assert.equal(spans[0]?.traceId, traceId);
  assert.equal(spans[0]?.route, "/health");
  assert.equal(spans[0]?.statusCode, 200);
  assert.equal(spans[0]?.requestId, response.headers["x-request-id"]);
});

test("CORS rejects hostile origins without reflecting them", async (t) => {
  const app = buildApp({ ...config, STELLOC_ALLOWED_ORIGINS: "https://safe.example" });
  t.after(() => app.close());
  const response = await app.inject({
    method: "OPTIONS",
    url: "/v1/organization/approval-authorities/1",
    headers: { origin: "https://hostile.example" },
  });
  assert.equal(response.statusCode, 403);
  assert.equal(response.headers["access-control-allow-origin"], undefined);
});
