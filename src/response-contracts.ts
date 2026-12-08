import { z } from "zod";

// Runtime response contracts are deliberately independent from service types.
const errorSchema = z
  .object({
    error: z
      .object({
        code: z.string().min(1).max(100),
        message: z.string().min(1).max(300),
        requestId: z.string().min(1),
      })
      .strict(),
  })
  .strict();
const uuid = z.string().uuid();
const jobAck = z.object({ id: uuid, status: z.literal("pending") }).strict();
const events = z
  .object({
    events: z.array(
      z
        .object({
          eventId: z.string(),
          vaultContractId: z.string(),
          transactionHash: z.string(),
          ledger: z.number(),
          ledgerClosedAt: z.string(),
          eventType: z.string(),
          allocationId: z.string().nullish(),
          paymentId: z.string().nullish(),
          payload: z.unknown(),
        })
        .passthrough(),
    ),
  })
  .strict();
const transaction = z
  .object({
    idempotencyKey: z.string(),
    transactionHash: z.string(),
    submissionStatus: z.string(),
    confirmationState: z.enum(["pending", "success", "failed"]),
    organizationId: uuid.optional(),
  })
  .strict();
const contracts: Record<string, z.ZodTypeAny> = {
  "GET /health": z
    .object({
      status: z.literal("ok"),
      service: z.literal("stelloc-backend"),
      environment: z.enum(["test", "development", "production"]).optional(),
    })
    .strict(),
  "GET /ready": z
    .object({
      status: z.literal("ready"),
      service: z.literal("stelloc-backend"),
    })
    .strict(),
  "GET /policy": z
    .object({
      networkMode: z.enum(["testnet", "mainnet"]),
      mainnetEnabled: z.boolean(),
      status: z.string(),
      custodyModel: z.string(),
      jurisdictions: z.array(z.string()),
      organizationTypes: z.array(z.string()),
      supportedTokenContractIds: z.array(z.string()),
      recordRetentionDays: z.number().nullable(),
      termsUrl: z.string().nullable(),
      privacyUrl: z.string().nullable(),
    })
    .passthrough(),
  "GET /release": z
    .object({
      status: z.string(),
      releaseId: z.string().nullable(),
      approved: z.boolean(),
    })
    .passthrough(),
  "POST /v1/auth/challenge": z
    .object({
      challengeId: uuid,
      message: z.string().min(1),
      expiresAt: z.string(),
    })
    .strict(),
  "POST /v1/auth/sessions": z
    .object({
      accessToken: z.string().min(1),
      tokenType: z.literal("Bearer"),
      expiresAt: z.string(),
      organizationId: uuid,
      memberId: uuid,
    })
    .strict(),
  "POST /v1/organization/connection-codes": z
    .object({
      id: uuid,
      code: z.string().min(40),
      expiresAt: z.string(),
    })
    .strict(),
  "POST /v1/organization/connection-codes/redeem": z
    .object({
      organizationId: uuid,
      memberId: uuid,
      connected: z.literal(true),
    })
    .strict(),
  "POST /v1/organization/connection-codes/:id/revoke": z
    .object({ revoked: z.literal(true) })
    .strict(),
  "POST /v1/organization/members": z
    .object({
      member: z
        .object({
          id: uuid,
          stellarAddress: z.string(),
          displayName: z.string(),
        })
        .strict(),
    })
    .strict(),
  "POST /v1/organization/roles": z
    .object({ granted: z.literal(true) })
    .strict(),
  "POST /v1/organization/approval-authorities": z
    .object({ created: z.literal(true) })
    .strict(),
  "POST /v1/payment-approvals/authorize": z
    .object({ authorized: z.literal(true) })
    .strict(),
  "POST /v1/vault/transactions": z
    .object({
      action: z.enum([
        "create-allocation",
        "deposit",
        "request-payment",
        "approve-payment",
        "execute-payment",
      ]),
      contractId: z.string(),
      transactionXdr: z.string().min(1),
    })
    .strict(),
  "POST /v1/vault/transactions/submit": transaction,
  "GET /v1/vault/transactions/:transactionHash/status": transaction,
  "POST /v1/audit/index": z.union([
    jobAck,
    z
      .object({ indexed: z.number().int().nonnegative(), cursor: z.string() })
      .strict(),
  ]),
  "POST /v1/jobs/reconcile": jobAck,
  "GET /v1/jobs/:id": z
    .object({
      id: uuid,
      type: z.enum([
        "audit-index",
        "transaction-reconcile",
        "alert-notification",
      ]),
      status: z.enum(["pending", "running", "succeeded", "dead"]),
      attempts: z.number().int(),
      maxAttempts: z.number().int(),
      result: z.unknown().nullable(),
      errorCode: z.string().nullable(),
    })
    .strict(),
  "POST /v1/jobs/:id/retry": z.object({ retried: z.literal(true) }).strict(),
  "GET /v1/audit/allocations/:allocationId": events,
  "GET /v1/audit/payments/:paymentId": events,
  "POST /v1/notifications/preferences": z.object({ saved: z.literal(true) }).strict(),
  "POST /v1/notifications/events": z.object({ queued: z.number().int().nonnegative() }).passthrough(),
  "GET /v1/notifications/inbox": z.object({ notifications: z.array(z.unknown()) }).strict(),
  "GET /v1/vault/lifecycle/:transactionHash": z.object({ transaction: z.object({
    transactionHash: z.string(), stage: z.string(), updatedAt: z.string(),
  }).passthrough() }).strict(),
  "GET /v1/audit/immutable/export": z.object({ integrityVerified: z.boolean(), records: z.array(z.unknown()) }).passthrough(),
  "POST /v1/compliance/accept": z.object({ accepted: z.literal(true) }).strict(),
  "POST /v1/privacy/requests": z.object({ id: uuid, status: z.literal("pending") }).strict(),
  "GET /v1/privacy/requests": z.object({ requests: z.array(z.unknown()) }).strict(),
  "GET /v1/privacy/export": z.object({
    generatedAt: z.string(),
    organization: z.unknown(),
    members: z.array(z.unknown()),
    roles: z.array(z.unknown()),
    authorities: z.array(z.unknown()),
    administrationEvents: z.array(z.unknown()),
    finance: z.record(z.array(z.unknown())),
    excluded: z.array(z.string()),
  }).strict(),
  "POST /v1/privacy/legal-holds": z.object({ id: uuid }).strict(),
  "POST /v1/privacy/retention/run": z.object({ purgedPrivacyOperations: z.number().int().nonnegative() }).strict(),

};
export function validateResponseForMethod(
  method: string,
  route: string,
  status: number,
  payload: unknown,
): void {
  if (status === 204 || (route === "/ready" && status === 503)) return;
  const schema =
    status >= 400 ? errorSchema : contracts[method.toUpperCase() + " " + route];
  if (!schema || !schema.safeParse(payload).success)
    throw new Error("API response contract mismatch");
}
