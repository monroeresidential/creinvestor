import type { SignedAuditChainEntry } from "@server/crypto";
import type { AppendAuditRequest } from "@server/durable-objects/audit-sequencer";
import type { Env } from "@server/env";

function getAuditStub(env: Env): DurableObjectStub {
  return env.AUDIT_SEQUENCER.get(env.AUDIT_SEQUENCER.idFromName("singleton"));
}

export async function appendAuditLog(
  env: Env,
  req: AppendAuditRequest
): Promise<SignedAuditChainEntry> {
  const stub = getAuditStub(env);
  const res = await stub.fetch("https://audit/append", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  const data = (await res.json()) as {
    ok: boolean;
    entry?: SignedAuditChainEntry;
    error?: string;
  };
  if (!res.ok || !data.ok || !data.entry) {
    throw new Error(data.error ?? "AuditSequencer append failed");
  }
  return data.entry;
}

export async function getAuditSequencerState(env: Env): Promise<{
  headSeq: number;
  headHash: string;
  headKeyVersion: number;
  replicatedUpToSeq: number;
  anchoredUpToSeq: number;
}> {
  const stub = getAuditStub(env);
  const res = await stub.fetch("https://audit/state", { method: "GET" });
  return (await res.json()) as {
    headSeq: number;
    headHash: string;
    headKeyVersion: number;
    replicatedUpToSeq: number;
    anchoredUpToSeq: number;
  };
}

/**
 * Anchors all unanchored audit entries in batches of 1,000 (draining any backlog > 1,000 so
 * rotation checkpoints are never left unanchored — L-b).
 */
export async function triggerAuditAnchor(
  env: Env
): Promise<{ ok: boolean; anchored: boolean; r2Key?: string; count: number; batches: number }> {
  const stub = getAuditStub(env);
  let totalCount = 0;
  let lastR2Key: string | undefined;
  let batches = 0;
  const maxBatches = 25;

  while (batches < maxBatches) {
    const res = await stub.fetch("https://audit/anchor", { method: "POST" });
    const data = (await res.json()) as {
      ok: boolean;
      anchored: boolean;
      r2Key?: string;
      count: number;
      hasMore?: boolean;
      error?: string;
    };
    if (!res.ok || !data.ok) {
      throw new Error(data.error ?? "Audit anchor failed");
    }
    if (!data.anchored) {
      break;
    }
    batches += 1;
    totalCount += data.count;
    lastR2Key = data.r2Key;
    if (!data.hasMore) {
      break;
    }
  }

  return {
    ok: true,
    anchored: totalCount > 0,
    r2Key: lastR2Key,
    count: totalCount,
    batches,
  };
}
