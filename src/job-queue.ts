import { randomUUID } from "node:crypto";
import type { Pool } from "pg";
import { z } from "zod";
import type { VaultAuditIndexer } from "./vault-audit.js";
import type { WalletTransactionSubmissionService } from "./wallet-transaction-submission.js";
import type { AlertSink, OperationalAlert } from "./operations.js";

const jobInputSchema = z.discriminatedUnion("type", [
  z
    .object({ type: z.literal("audit-index"), payload: z.object({}).strict() })
    .strict(),
  z
    .object({
      type: z.literal("transaction-reconcile"),
      payload: z
        .object({ transactionHash: z.string().regex(/^[0-9a-f]{64}$/i) })
        .strict(),
    })
    .strict(),
  z
    .object({
      type: z.literal("alert-notification"),
      payload: z
        .object({
          service: z.literal("stelloc-backend"),
          severity: z.literal("critical"),
          dependency: z.enum(["database", "stellar_rpc", "security"]),
          operation: z.string().min(1).max(80),
          occurredAt: z.string().datetime(),
          message: z.string().max(240),
        })
        .strict(),
    })
    .strict(),
]);
export type JobInput = z.infer<typeof jobInputSchema>;
export type JobType = JobInput["type"];
export type JobStatus = "pending" | "running" | "succeeded" | "dead";
export interface BackgroundJob {
  id: string;
  organizationId: string;
  type: JobType;
  payload: unknown;
  status: JobStatus;
  attempts: number;
  maxAttempts: number;
  availableAt: number;
  lockedUntil?: number;
  result?: unknown;
  errorCode?: string;
}
export interface JobStore {
  enqueue(job: BackgroundJob): Promise<void>;
  get(id: string, organizationId: string): Promise<BackgroundJob | undefined>;
  claim(): Promise<BackgroundJob | undefined>;
  succeed(job: BackgroundJob, result: unknown): Promise<void>;
  fail(job: BackgroundJob, errorCode: string): Promise<void>;
  retryDead(id: string, organizationId: string): Promise<boolean>;
}
export class MemoryJobStore implements JobStore {
  readonly jobs = new Map<string, BackgroundJob>();
  async enqueue(job: BackgroundJob) {
    this.jobs.set(job.id, job);
  }
  async get(id: string, organizationId: string) {
    const job = this.jobs.get(id);
    return job?.organizationId === organizationId ? { ...job } : undefined;
  }
  async claim() {
    const now = Date.now();
    const job = [...this.jobs.values()].find(
      (entry) =>
        (entry.status === "pending" && entry.availableAt <= now) ||
        (entry.status === "running" && (entry.lockedUntil ?? Infinity) <= now),
    );
    if (!job) return undefined;
    job.status = "running";
    job.attempts++;
    job.lockedUntil = now + 300_000;
    return { ...job };
  }
  async succeed(job: BackgroundJob, result: unknown) {
    const existing = this.jobs.get(job.id);
    if (!existing) return;
    existing.status = "succeeded";
    existing.result = result;
    existing.lockedUntil = undefined;
  }
  async fail(job: BackgroundJob, errorCode: string) {
    const existing = this.jobs.get(job.id);
    if (!existing) return;
    existing.errorCode = errorCode;
    existing.status = job.attempts >= job.maxAttempts ? "dead" : "pending";
    existing.availableAt =
      Date.now() + Math.min(60_000, 1000 * 2 ** job.attempts);
    existing.lockedUntil = undefined;
  }
  async retryDead(id: string, organizationId: string) {
    const entry = this.jobs.get(id);
    if (
      !entry ||
      entry.organizationId !== organizationId ||
      entry.status !== "dead"
    )
      return false;
    entry.status = "pending";
    entry.attempts = 0;
    entry.availableAt = Date.now();
    entry.errorCode = undefined;
    return true;
  }
}
export class PostgresJobStore implements JobStore {
  constructor(private readonly pool: Pool) {}
  private map(row: Record<string, unknown>): BackgroundJob {
    return {
      id: String(row.id),
      organizationId: String(row.organization_id),
      type: row.type as JobType,
      payload: row.payload,
      status: row.status as JobStatus,
      attempts: Number(row.attempts),
      maxAttempts: Number(row.max_attempts),
      availableAt: new Date(row.available_at as string).getTime(),
      lockedUntil: row.locked_until
        ? new Date(row.locked_until as string).getTime()
        : undefined,
      result: row.result,
      errorCode: row.error_code ? String(row.error_code) : undefined,
    };
  }
  async enqueue(job: BackgroundJob) {
    await this.pool.query(
      `INSERT INTO background_jobs (id, organization_id, type, payload, status, attempts, max_attempts, available_at)
       VALUES ($1, $2, $3, $4::jsonb, 'pending', 0, $5, NOW())`,
      [
        job.id,
        job.organizationId,
        job.type,
        JSON.stringify(job.payload),
        job.maxAttempts,
      ],
    );
  }
  async get(id: string, organizationId: string) {
    const result = await this.pool.query(
      `SELECT * FROM background_jobs WHERE id = $1 AND organization_id = $2`,
      [id, organizationId],
    );
    return result.rows[0] ? this.map(result.rows[0]) : undefined;
  }
  async claim() {
    // Exhausted leases are dead-lettered without running the handler again.
    await this.pool.query(
      "UPDATE background_jobs SET status = 'dead', locked_until = NULL, error_code = 'WORKER_LEASE_EXPIRED', updated_at = NOW() WHERE status = 'running' AND locked_until <= NOW() AND attempts >= max_attempts",
    );
    const result = await this.pool.query(
      `WITH candidate AS (
         SELECT id FROM background_jobs
         WHERE (status = 'pending' AND available_at <= NOW())
            OR (status = 'running' AND locked_until <= NOW() AND attempts < max_attempts)
         ORDER BY available_at, id FOR UPDATE SKIP LOCKED LIMIT 1
       ) UPDATE background_jobs AS job SET status = 'running', attempts = job.attempts + 1,
         locked_until = NOW() + INTERVAL '5 minutes', updated_at = NOW()
         FROM candidate WHERE job.id = candidate.id RETURNING job.*`,
    );
    return result.rows[0] ? this.map(result.rows[0]) : undefined;
  }
  async succeed(job: BackgroundJob, result: unknown) {
    await this.pool.query(
      `UPDATE background_jobs SET status = 'succeeded', result = $2::jsonb,
       locked_until = NULL, updated_at = NOW() WHERE id = $1 AND status = 'running' AND attempts = $3`,
      [job.id, JSON.stringify(result ?? null), job.attempts],
    );
  }
  async fail(job: BackgroundJob, errorCode: string) {
    await this.pool.query(
      `UPDATE background_jobs SET status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'pending' END,
       error_code = $2, locked_until = NULL,
       available_at = NOW() + (LEAST(60, POWER(2, attempts)) * INTERVAL '1 second'),
       updated_at = NOW() WHERE id = $1 AND status = 'running' AND attempts = $3`,
      [job.id, errorCode, job.attempts],
    );
  }
  async retryDead(id: string, organizationId: string) {
    const result = await this.pool.query(
      `UPDATE background_jobs SET status = 'pending', attempts = 0, error_code = NULL,
       available_at = NOW(), locked_until = NULL, updated_at = NOW()
       WHERE id = $1 AND organization_id = $2 AND status = 'dead' RETURNING id`,
      [id, organizationId],
    );
    return Boolean(result.rowCount);
  }
}
export class JobQueue {
  constructor(private readonly store: JobStore) {}
  async enqueue(organizationId: string, input: JobInput) {
    const parsed = jobInputSchema.parse(input);
    const id = randomUUID();
    await this.store.enqueue({
      id,
      organizationId,
      type: parsed.type,
      payload: parsed.payload,
      status: "pending",
      attempts: 0,
      maxAttempts: 5,
      availableAt: Date.now(),
    });
    return { id, status: "pending" as const };
  }
  async get(id: string, organizationId: string) {
    return this.store.get(id, organizationId);
  }
  async retryDead(id: string, organizationId: string) {
    return this.store.retryDead(id, organizationId);
  }
  async runOnce(handlers: {
    auditIndexer: VaultAuditIndexer;
    submissions: WalletTransactionSubmissionService;
    alertSink?: AlertSink;
  }): Promise<boolean> {
    const job = await this.store.claim();
    if (!job) return false;
    try {
      const input = jobInputSchema.parse({
        type: job.type,
        payload: job.payload,
      });
      let result: unknown;
      switch (input.type) {
        case "audit-index":
          result = await handlers.auditIndexer.sync();
          break;
        case "transaction-reconcile":
          result = await handlers.submissions.status(
            input.payload.transactionHash,
            job.organizationId,
          );
          break;
        case "alert-notification":
          if (!handlers.alertSink) throw new Error("Alert sink unavailable");
          await handlers.alertSink(input.payload as OperationalAlert);
          result = { delivered: true };
          break;
      }
      await this.store.succeed(job, result);
    } catch {
      // Never persist raw exceptions: they might include credentials or RPC payloads.
      await this.store.fail(job, "JOB_EXECUTION_FAILED");
    }
    return true;
  }
}
