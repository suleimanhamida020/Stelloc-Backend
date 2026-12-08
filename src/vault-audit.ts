import { scValToNative } from "@stellar/stellar-sdk";
import { ResilientRpc } from "./resilient-rpc.js";
import { canonical } from "./immutable-audit.js";
import type { OperationalMonitor } from "./operations.js";
import type { NotificationService, NotificationEvent } from "./notifications.js";
import type { Pool } from "pg";

import type { AppConfig } from "./config.js";

const supportedEventTypes = new Set([
  "AllocationCreated",
  "FundsDeposited",
  "PaymentRequested",
  "PaymentApproved",
  "PaymentExecuted",
]);

export interface VaultAuditRecord {
  eventId: string;
  vaultContractId: string;
  transactionHash: string;
  ledger: number;
  ledgerClosedAt: string;
  eventType: string;
  allocationId?: string;
  paymentId?: string;
  payload: unknown;
  schemaVersion?: number;
}

export interface VaultAuditStore {
  getCursor(contractId: string): Promise<string | undefined>;
  savePage(
    contractId: string,
    cursor: string,
    records: VaultAuditRecord[],
  ): Promise<void>;
  listAllocation(
    contractId: string,
    allocationId: string,
    organizationId?: string,
  ): Promise<VaultAuditRecord[]>;
  listPayment(
    contractId: string,
    paymentId: string,
    organizationId?: string,
  ): Promise<VaultAuditRecord[]>;
}

export class InMemoryVaultAuditStore implements VaultAuditStore {
  private readonly cursors = new Map<string, string>();
  private readonly records = new Map<string, VaultAuditRecord>();

  public async getCursor(contractId: string): Promise<string | undefined> {
    return this.cursors.get(contractId);
  }

  public async savePage(
    contractId: string,
    cursor: string,
    records: VaultAuditRecord[],
  ): Promise<void> {
    for (const record of records) {
      const existing = this.records.get(record.eventId);
      if (existing && canonical(existing) !== canonical(record))
        throw new Error("RPC returned conflicting data for an existing event ID");
      this.records.set(record.eventId, record);
    }
    this.cursors.set(contractId, cursor);
  }

  public async listAllocation(contractId: string, allocationId: string) {
    return this.list(contractId, "allocationId", allocationId);
  }

  public async listPayment(contractId: string, paymentId: string) {
    return this.list(contractId, "paymentId", paymentId);
  }

  private list(
    contractId: string,
    idField: "allocationId" | "paymentId",
    id: string,
  ): VaultAuditRecord[] {
    return [...this.records.values()]
      .filter(
        (record) =>
          record.vaultContractId === contractId && record[idField] === id,
      )
      .sort(
        (left, right) =>
          left.ledger - right.ledger ||
          left.eventId.localeCompare(right.eventId),
      );
  }
}

export class PostgresVaultAuditStore implements VaultAuditStore {
  public constructor(private readonly pool: Pool) {}

  public async getCursor(contractId: string): Promise<string | undefined> {
    const result = await this.pool.query<{ rpc_cursor: string }>(
      "SELECT rpc_cursor FROM vault_event_cursors WHERE vault_contract_id = $1",
      [contractId],
    );
    return result.rows[0]?.rpc_cursor;
  }

  public async savePage(
    contractId: string,
    cursor: string,
    records: VaultAuditRecord[],
  ): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      for (const record of records) {
        const inserted = await client.query(
          `INSERT INTO vault_audit_events (
            event_id, vault_contract_id, transaction_hash, ledger_sequence,
            event_type, allocation_id, payment_id, payload, ledger_closed_at, schema_version
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10)
          ON CONFLICT (event_id) DO NOTHING
          RETURNING event_id`,
          [
            record.eventId,
            record.vaultContractId,
            record.transactionHash,
            record.ledger,
            record.eventType,
            record.allocationId ?? null,
            record.paymentId ?? null,
            JSON.stringify(record.payload),
            record.ledgerClosedAt,
            record.schemaVersion ?? 1,
          ],
        );
        if ((inserted.rowCount ?? 0) === 0) {
          const previous = await client.query<{
            vault_contract_id: string; transaction_hash: string; ledger_sequence: string;
            event_type: string; allocation_id: string | null; payment_id: string | null;
            payload: unknown; schema_version: number;
          }>(`SELECT vault_contract_id, transaction_hash, ledger_sequence::text, event_type,
                   allocation_id::text, payment_id::text, payload, schema_version
               FROM vault_audit_events WHERE event_id=$1`, [record.eventId]);
          const existing = previous.rows[0];
          if (!existing || existing.vault_contract_id !== record.vaultContractId ||
              existing.transaction_hash !== record.transactionHash ||
              Number(existing.ledger_sequence) !== record.ledger ||
              existing.event_type !== record.eventType ||
              (existing.allocation_id ?? undefined) !== record.allocationId ||
              (existing.payment_id ?? undefined) !== record.paymentId ||
              canonical(existing.payload) !== canonical(record.payload) ||
              existing.schema_version !== (record.schemaVersion ?? 1))
            throw new Error("Conflicting indexed event; refusing cursor advancement");
        }
      }
      const lastIndexedLedger = records.reduce<number | null>(
        (max, item) => max === null ? item.ledger : Math.max(max, item.ledger), null);
      await client.query(
        `INSERT INTO vault_event_cursors (vault_contract_id, rpc_cursor, last_indexed_ledger)
         VALUES ($1, $2, $3)
         ON CONFLICT (vault_contract_id)
         DO UPDATE SET rpc_cursor = EXCLUDED.rpc_cursor,
           last_indexed_ledger = GREATEST(vault_event_cursors.last_indexed_ledger, EXCLUDED.last_indexed_ledger),
           updated_at = NOW()`,
        [contractId, cursor, lastIndexedLedger],
      );
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  public async listAllocation(
    contractId: string,
    allocationId: string,
    organizationId?: string,
  ) {
    return this.list(contractId, "allocation_id", allocationId, organizationId);
  }

  public async listPayment(
    contractId: string,
    paymentId: string,
    organizationId?: string,
  ) {
    return this.list(contractId, "payment_id", paymentId, organizationId);
  }

  private async list(
    contractId: string,
    idColumn: "allocation_id" | "payment_id",
    id: string,
    organizationId?: string,
  ): Promise<VaultAuditRecord[]> {
    const result = await this.pool.query<VaultAuditRecord>(
      `SELECT event_id AS "eventId", vault_contract_id AS "vaultContractId",
        transaction_hash AS "transactionHash", ledger_sequence::text AS ledger,
        ledger_closed_at AS "ledgerClosedAt", event_type AS "eventType",
        allocation_id::text AS "allocationId", payment_id::text AS "paymentId", payload
       FROM vault_audit_events
       WHERE vault_contract_id = $1 AND ${idColumn} = $2
         ${organizationId ? "AND EXISTS (SELECT 1 FROM organization_vaults WHERE organization_id = $3 AND vault_contract_id = $1)" : ""}
       ORDER BY ledger_sequence, event_id`,
      organizationId ? [contractId, id, organizationId] : [contractId, id],
    );
    return result.rows.map((record) => ({
      ...record,
      ledger: Number(record.ledger),
    }));
  }
}

interface IndexedRpcEvent {
  id: string;
  contractId?: string;
  ledger: number;
  ledgerClosedAt: string;
  txHash: string;
  topics: unknown[];
  value: unknown;
}

export interface VaultEventSource {
  getEvents(request: { cursor?: string; startLedger?: number }): Promise<{
    cursor: string;
    events: IndexedRpcEvent[];
  }>;
  getLatestLedger?(): Promise<number>;
}

class StellarVaultEventSource implements VaultEventSource {
  private readonly server: ResilientRpc;

  public constructor(private readonly config: AppConfig, monitor?: OperationalMonitor) {
    this.server = new ResilientRpc(
      config.STELLAR_RPC_URL,
      (config.STELLAR_RPC_FALLBACK_URLS ?? "").split(",").map(value => value.trim()).filter(Boolean),
      { monitor, timeoutMs: config.STELLAR_RPC_TIMEOUT_MS, expectedNetworkPassphrase: config.STELLAR_NETWORK_PASSPHRASE },
    );
  }
  public async getLatestLedger(): Promise<number> {
    return (await this.server.getLatestLedger()).sequence;
  }

  public async getEvents(request: { cursor?: string; startLedger?: number }) {
    const response = request.cursor
      ? await this.server.getEvents({
          cursor: request.cursor,
          filters: [
            {
              type: "contract",
              contractIds: [this.config.STELLOC_VAULT_CONTRACT_ID],
            },
          ],
          limit: 100,
        })
      : await this.server.getEvents({
          startLedger:
            request.startLedger ?? this.config.STELLOC_EVENT_START_LEDGER,
          filters: [
            {
              type: "contract",
              contractIds: [this.config.STELLOC_VAULT_CONTRACT_ID],
            },
          ],
          limit: 100,
        });
    return {
      cursor: response.cursor,
      events: response.events.map((event) => ({
        id: event.id,
        contractId: event.contractId?.contractId(),
        ledger: event.ledger,
        ledgerClosedAt: event.ledgerClosedAt,
        txHash: event.txHash,
        topics: event.topic.map((topic) => scValToNative(topic)),
        value: scValToNative(event.value),
      })),
    };
  }
}

export class VaultAuditIndexer {
  private readonly source: VaultEventSource;
  private inProgress = false;
  private readonly monitor?: OperationalMonitor;
  private latestIndexedAt?: string;

  public getLatestEventLagSeconds(now = Date.now()): number | undefined {
    const timestamp = this.latestIndexedAt ? Date.parse(this.latestIndexedAt) : NaN;
    return Number.isFinite(timestamp) ? Math.max(0, (now - timestamp) / 1000) : undefined;
  }

  public constructor(
    private readonly config: AppConfig,
    private readonly store: VaultAuditStore,
    source?: VaultEventSource,
    monitor?: OperationalMonitor,
    private readonly notifications?: NotificationService,
    private readonly organizationId?: string,
  ) {
    this.monitor = monitor;
    this.source = source ?? new StellarVaultEventSource(config, monitor);
  }

  public async sync(): Promise<{ indexed: number; cursor: string }> {
    const result = await this.syncAll(1);
    return { indexed: result.indexed, cursor: result.cursor };
  }

  public async syncAll(maxPages = 20): Promise<{ indexed: number; cursor: string; pages: number; lagLedgers?: number }> {
    if (this.inProgress) throw new Error("Indexer already running; concurrent cursor advancement is unsafe");
    if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > 100) throw new Error("maxPages must be 1..100");
    this.inProgress = true;
    let indexed = 0, pages = 0;
    let cursor = "";
    let lastLedger: number | undefined;
    try {
      cursor = await this.store.getCursor(this.config.STELLOC_VAULT_CONTRACT_ID) ?? "";
      for (let pageNumber = 0; pageNumber < maxPages; pageNumber++) {
        const page = await this.source.getEvents(cursor
          ? { cursor }
          : { startLedger: this.config.STELLOC_EVENT_START_LEDGER });
        if (!page || typeof page.cursor !== "string" || !Array.isArray(page.events))
          throw new Error("Invalid event-index response");
        if (page.cursor === cursor && pages > 0) break;
        const records = page.events
          .filter(event => event.contractId === this.config.STELLOC_VAULT_CONTRACT_ID)
          .map(event => toAuditRecord(event, this.config.STELLOC_VAULT_CONTRACT_ID))
          .filter((record): record is VaultAuditRecord => record !== undefined);
        // Queue notifications BEFORE the cursor checkpoint. Event IDs deduplicate
        // retries after a crash, preventing missed deliveries on replay.
        if (this.notifications && this.organizationId)
          for (const record of records) {
            const eventType: NotificationEvent | undefined = record.eventType === "PaymentRequested"
              ? "approval_requested" : record.eventType === "PaymentExecuted" ? "settlement_confirmed" : undefined;
            if (eventType) await this.notifications.enqueueForEvent(this.organizationId, record.eventId, eventType);
          }
        // The cursor is committed only after every event in the page is durable.
        await this.store.savePage(this.config.STELLOC_VAULT_CONTRACT_ID, page.cursor, records);
        for (const record of records)
          if (!this.latestIndexedAt || record.ledgerClosedAt > this.latestIndexedAt)
            this.latestIndexedAt = record.ledgerClosedAt;
        indexed += records.length;
        pages += 1;
        cursor = page.cursor;
        for (const record of records) lastLedger = Math.max(lastLedger ?? 0, record.ledger);
        if (page.events.length < 100 || !page.cursor) break;
      }
      const latest = this.source.getLatestLedger ? await this.source.getLatestLedger().catch(() => undefined) : undefined;
      const lagLedgers = latest !== undefined && lastLedger !== undefined ? Math.max(0, latest - lastLedger) : undefined;
      this.monitor?.recordIndexerProgress(indexed, pages, lagLedgers);
      return { indexed, cursor, pages, ...(lagLedgers === undefined ? {} : { lagLedgers }) };
    } catch (error) {
      await this.monitor?.recordDependencyFailure("stellar_rpc", "event_index", error);
      throw error;
    } finally {
      this.inProgress = false;
    }
  }
}

function toAuditRecord(
  event: IndexedRpcEvent,
  vaultContractId: string,
): VaultAuditRecord | undefined {
  const eventType = String(event.topics[0] ?? "");
  if (!supportedEventTypes.has(eventType)) return undefined;

  const paymentEvent = eventType.startsWith("Payment");
  const paymentId = paymentEvent ? stringId(event.topics[1]) : undefined;
  const allocationId =
    eventType === "PaymentRequested"
      ? stringId(event.topics[2])
      : eventType === "AllocationCreated" || eventType === "FundsDeposited"
        ? stringId(event.topics[1])
        : undefined;

  return {
    eventId: event.id,
    vaultContractId,
    transactionHash: event.txHash,
    ledger: event.ledger,
    ledgerClosedAt: event.ledgerClosedAt,
    eventType,
    allocationId,
    paymentId,
    payload: jsonSafe(event.value),
    schemaVersion: 1,
  };
}

function stringId(value: unknown): string | undefined {
  return typeof value === "bigint" ||
    typeof value === "number" ||
    typeof value === "string"
    ? String(value)
    : undefined;
}

function jsonSafe(value: unknown): unknown {
  return JSON.parse(
    JSON.stringify(value, (_, item: unknown) =>
      typeof item === "bigint" ? item.toString() : item,
    ),
  );
}
