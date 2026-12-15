import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { InspectionRecord, LedgerEntry, PersistedState, PolicyConfig } from './types.js';
import { DEFAULT_POLICY } from './schemas.js';

export function computeBlockHash(entry: Omit<LedgerEntry, 'hash'>): string {
  const canonical = JSON.stringify({
    id: entry.id,
    time: entry.time,
    session: entry.session,
    tool: entry.tool,
    source: entry.source,
    risk: entry.risk,
    verdict: entry.verdict,
    latency: entry.latency,
    action: entry.action,
    decision: entry.decision,
    audit: entry.audit,
    message: entry.message,
    prev_hash: entry.prev_hash,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function verifyChain(logs: LedgerEntry[]): number {
  for (let i = 0; i < logs.length; i++) {
    const entry = logs[i];
    const expectedPrev = i === 0 ? '0'.repeat(64) : logs[i - 1].hash;
    const { hash, ...rest } = entry;
    const expectedHash = computeBlockHash(rest);
    if (entry.prev_hash !== expectedPrev || hash !== expectedHash) {
      return entry.id;
    }
  }
  return 0;
}

export class AegisStore {
  public policy: PolicyConfig = structuredClone(DEFAULT_POLICY);
  public audit = false;
  public logs: LedgerEntry[] = [];
  public requests: InspectionRecord[] = [];
  public tamperBackup: LedgerEntry | null = null;
  private filePath: string | null;

  constructor(filePath: string | null = null) {
    this.filePath = filePath;
    if (filePath && fs.existsSync(filePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as PersistedState;
        this.policy = parsed.policy ?? structuredClone(DEFAULT_POLICY);
        this.audit = Boolean(parsed.audit);
        this.logs = Array.isArray(parsed.logs) ? parsed.logs : [];
        this.requests = Array.isArray(parsed.requests) ? parsed.requests : [];
        this.tamperBackup = parsed.tamperBackup ?? null;
      } catch {
        // Corrupted local store: start fresh
      }
    }
  }

  public appendLedger(record: InspectionRecord, action = 'Inspection'): LedgerEntry {
    const prev_hash = this.logs.at(-1)?.hash ?? '0'.repeat(64);
    const body: Omit<LedgerEntry, 'hash'> = {
      id: this.logs.length + 1,
      time: record.time,
      session: record.session,
      tool: record.tool,
      source: record.source,
      risk: record.risk,
      verdict: record.verdict,
      latency: record.latency,
      action,
      decision: record.decision,
      audit: record.audit,
      message: record.message,
      prev_hash,
    };
    const entry: LedgerEntry = { ...body, hash: computeBlockHash(body) };
    this.logs.push(entry);
    this.save();
    return entry;
  }

  public simulateTamper(): { corrupt: number; tamperedId: number | null } {
    if (this.tamperBackup || this.logs.length === 0) {
      return { corrupt: verifyChain(this.logs), tamperedId: this.tamperBackup?.id ?? null };
    }
    const idx = Math.max(0, this.logs.length - 4);
    const target = this.logs[idx];
    this.tamperBackup = { ...target };
    target.risk = (target.risk + 37) % 101;
    this.save();
    return { corrupt: verifyChain(this.logs), tamperedId: target.id };
  }

  public restoreTamper(): { corrupt: number } {
    if (this.tamperBackup) {
      const idx = this.tamperBackup.id - 1;
      if (idx >= 0 && idx < this.logs.length) {
        this.logs[idx] = { ...this.tamperBackup };
      }
      this.tamperBackup = null;
      this.save();
    }
    return { corrupt: verifyChain(this.logs) };
  }

  public save(): void {
    if (!this.filePath) return;
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      const data: PersistedState = {
        policy: this.policy,
        audit: this.audit,
        logs: this.logs,
        requests: this.requests,
        tamperBackup: this.tamperBackup,
      };
      const tmp = `${this.filePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Read-only serverless environments (e.g. Vercel) keep state in-memory cleanly
    }
  }
}
