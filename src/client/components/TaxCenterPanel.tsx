import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Database,
  Download,
  Eye,
  FileSpreadsheet,
  HardDriveDownload,
  Send,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { sanitizeTaxFilename } from "@shared/k1-hints";
import { extractK1HintsInBrowser, type ExtractedK1Hints } from "../lib/k1-pdf-hints";
import { PdfCanvasPreview } from "./PdfCanvasPreview";

interface TaxCenterPanelProps {
  userRole: string;
  stepUpValid: boolean;
  offerings: Array<{ id: string; name: string }>;
}

interface ProfileCandidate {
  profileId: string;
  profileName: string;
  legalName: string;
  entityType: string;
  taxIdType: string | null;
  taxIdLast4: string | null;
  contactName: string;
  contactEmail: string;
  confidenceScore: number;
  matchReasons: string[];
  suggestedOfferingId: string | null;
  holdingOfferings: Array<{ offeringId: string; offeringName: string }>;
}

interface StagedK1File {
  clientFileId: string;
  file: File;
  hints: ExtractedK1Hints;
  candidates: ProfileCandidate[];
  selectedProfileId: string;
  selectedOfferingId: string;
  taxYear: number;
  category: "tax_k1" | "tax_other";
  notifyInvestor: boolean;
  confirmedByHuman: boolean;
  uploadStatus: "pending" | "uploading" | "uploaded" | "error";
  uploadError?: string;
}

interface TrackerOfferingSummary {
  offeringId: string;
  offeringName: string;
  offeringStatus: string;
  expectation: {
    expectedDeliveryDate: string | null;
    status: string;
    notes: string | null;
    updatedAt: string;
  } | null;
  totalHoldings: number;
  notifiedCount: number;
  uploadedCount: number;
  missingCount: number;
}

interface TrackerRow {
  holdingId: string;
  offeringId: string;
  offeringName: string;
  profileId: string;
  profileName: string;
  legalName: string;
  taxIdLast4: string | null;
  contactName: string;
  contactEmail: string;
  k1Status: "notified" | "uploaded" | "expected" | "missing";
  expectedDeliveryDate: string | null;
  documentId: string | null;
  documentTitle: string | null;
  documentUploadedAt: string | null;
  deliveryStatus: string | null;
}

interface TaxRequestRow {
  id: string;
  profile_id: string;
  profile_name: string;
  legal_name: string;
  offering_name: string | null;
  tax_year: number;
  document_type: string;
  notes: string | null;
  status: string;
  resolution_note: string | null;
  requester_name: string;
  requester_email: string;
  created_at: string;
}

interface BackupRunRow {
  id: string;
  trigger_type: string;
  status: string;
  r2_prefix: string;
  manifest_key: string | null;
  table_count: number;
  total_rows: number;
  total_bytes: number;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
}

interface ProfileOption {
  id: string;
  profile_name: string;
  legal_name: string;
  tax_id_last4: string | null;
}

export function TaxCenterPanel({ userRole, stepUpValid, offerings }: TaxCenterPanelProps) {
  const defaultTaxYear = new Date().getUTCFullYear() - 1;
  const [taxYear, setTaxYear] = useState<number>(defaultTaxYear);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Tracker & profiles
  const [offeringSummaries, setOfferingSummaries] = useState<TrackerOfferingSummary[]>([]);
  const [trackerRows, setTrackerRows] = useState<TrackerRow[]>([]);
  const [allProfiles, setAllProfiles] = useState<ProfileOption[]>([]);
  const [requests, setRequests] = useState<TaxRequestRow[]>([]);
  const [backups, setBackups] = useState<BackupRunRow[]>([]);

  // Bulk K-1 browser hint extraction & human confirmation staging queue
  const [stagedFiles, setStagedFiles] = useState<StagedK1File[]>([]);
  const [scanningFiles, setScanningFiles] = useState(false);

  // Expectation form state
  const [expOfferingId, setExpOfferingId] = useState("");
  const [expDate, setExpDate] = useState("");
  const [expStatus, setExpStatus] = useState<"pending" | "in_progress" | "ready" | "delayed">("in_progress");
  const [expNotes, setExpNotes] = useState("");

  // PDF Canvas Preview
  const [previewDoc, setPreviewDoc] = useState<{ id: string; title: string } | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [trackerRes, reqRes, profRes] = await Promise.all([
        fetch(`/api/tax/tracker?taxYear=${taxYear}`),
        fetch("/api/tax/requests"),
        fetch("/api/crm/profiles"),
      ]);
      if (trackerRes.ok) {
        const tData = (await trackerRes.json()) as {
          offerings: TrackerOfferingSummary[];
          rows: TrackerRow[];
        };
        setOfferingSummaries(tData.offerings);
        setTrackerRows(tData.rows);
      }
      if (reqRes.ok) {
        const rData = (await reqRes.json()) as { requests: TaxRequestRow[] };
        setRequests(rData.requests);
      }
      if (profRes.ok) {
        const pData = (await profRes.json()) as { profiles: ProfileOption[] };
        setAllProfiles(pData.profiles);
      }
      if (userRole === "sponsor_admin") {
        const bRes = await fetch("/api/admin/security/backups");
        if (bRes.ok) {
          const bData = (await bRes.json()) as { backups: BackupRunRow[] };
          setBackups(bData.backups);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Tax Center data");
    }
  }, [taxYear, userRole]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleSelectK1Files(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    setError(null);
    setNotice(null);
    setScanningFiles(true);
    try {
      const files = Array.from(fileList).slice(0, 50);
      // Extract matching hints locally in the browser using hardened pdfjs-dist Web Worker (bounded concurrency = 3 to avoid memory spikes).
      const extracted: Array<{ clientFileId: string; file: File; hints: ExtractedK1Hints }> = [];
      const SCAN_CONCURRENCY = 3;
      for (let i = 0; i < files.length; i += SCAN_CONCURRENCY) {
        const batch = files.slice(i, i + SCAN_CONCURRENCY);
        const batchResults = await Promise.all(
          batch.map(async (file) => ({
            clientFileId: crypto.randomUUID(),
            file,
            hints: await extractK1HintsInBrowser(file),
          }))
        );
        extracted.push(...batchResults);
      }

      const matchRes = await fetch("/api/tax/match-candidates", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hints: extracted.map((e) => ({
            clientFileId: e.clientFileId,
            // Redact any TIN-like digit sequences from filename BEFORE sending to matcher (B1)
            filename: sanitizeTaxFilename(e.file.name),
            taxIdLast4: e.hints.taxIdLast4,
            entityNameHint: e.hints.entityNameHint,
            offeringNameHint: e.hints.offeringNameHint,
            taxYearHint: e.hints.taxYearHint,
          })),
        }),
      });
      if (!matchRes.ok) {
        const d = (await matchRes.json().catch(() => ({}))) as { error?: string };
        throw new Error(d.error ?? "Candidate matching failed");
      }
      const matchData = (await matchRes.json()) as {
        matches: Array<{ clientFileId: string; candidates: ProfileCandidate[] }>;
      };
      const matchByFile = new Map(matchData.matches.map((m) => [m.clientFileId, m.candidates]));

      const nextStaged: StagedK1File[] = extracted.map((e) => {
        const candidates = matchByFile.get(e.clientFileId) ?? [];
        const top = candidates[0];
        return {
          clientFileId: e.clientFileId,
          file: e.file,
          hints: e.hints,
          candidates,
          selectedProfileId: top?.profileId ?? "",
          selectedOfferingId: top?.suggestedOfferingId ?? "",
          taxYear: e.hints.taxYearHint ?? taxYear,
          category: "tax_k1",
          notifyInvestor: true,
          confirmedByHuman: false, // Mandatory human confirmation BEFORE upload!
          uploadStatus: "pending",
        };
      });

      setStagedFiles((prev) => [...prev, ...nextStaged]);
      setNotice(
        `Scanned ${files.length} PDF(s) locally in browser. Review each matched investor profile and check "Confirm Match" before uploading.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to extract K-1 hints");
    } finally {
      setScanningFiles(false);
    }
  }

  function updateStaged(clientFileId: string, patch: Partial<StagedK1File>) {
    setStagedFiles((prev) =>
      prev.map((item) => (item.clientFileId === clientFileId ? { ...item, ...patch } : item))
    );
  }

  async function handleUploadSingleStaged(item: StagedK1File) {
    if (!item.confirmedByHuman || !item.selectedProfileId) {
      setError("Select an investor profile and explicitly confirm the match before uploading.");
      return;
    }
    setError(null);
    updateStaged(item.clientFileId, { uploadStatus: "uploading", uploadError: undefined });

    try {
      const form = new FormData();
      // Send sanitized filename (never raw TIN-laden filename) over the wire (B1)
      form.append("file", item.file, sanitizeTaxFilename(item.file.name));
      form.append("category", item.category);
      form.append("profileId", item.selectedProfileId);
      form.append("taxYear", String(item.taxYear));
      if (item.selectedOfferingId) form.append("offeringId", item.selectedOfferingId);
      form.append("confirmedByHuman", "true");
      form.append("notifyInvestor", item.notifyInvestor ? "true" : "false");

      const res = await fetch("/api/tax/documents", { method: "POST", body: form });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        throw new Error(data.error ?? `Upload failed (${res.status})`);
      }

      updateStaged(item.clientFileId, { uploadStatus: "uploaded" });
      setNotice(`Encrypted and uploaded ${item.file.name} into private R2.`);
      await loadAll();
    } catch (err) {
      updateStaged(item.clientFileId, {
        uploadStatus: "error",
        uploadError: err instanceof Error ? err.message : "Upload failed",
      });
    }
  }

  async function handleUploadAllConfirmed() {
    const ready = stagedFiles.filter(
      (f) => f.uploadStatus === "pending" && f.confirmedByHuman && f.selectedProfileId
    );
    if (ready.length === 0) {
      setError("No confirmed K-1 files are ready to upload.");
      return;
    }
    for (const item of ready) {
      await handleUploadSingleStaged(item);
    }
  }

  async function handleSaveExpectation(e: FormEvent) {
    e.preventDefault();
    if (!expOfferingId) return;
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/tax/expectations", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          offeringId: expOfferingId,
          taxYear,
          expectedDeliveryDate: expDate || null,
          status: expStatus,
          notes: expNotes || null,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error ?? "Failed to update expected delivery date");
      setNotice("Saved expected K-1 delivery date.");
      setExpNotes("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save expectation");
    }
  }

  async function handleNotifyInvestor(docId: string) {
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/tax/documents/${encodeURIComponent(docId)}/notify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = (await res.json().catch(() => ({}))) as {
        error?: string;
        queued?: boolean;
        reason?: string;
      };
      if (!res.ok) throw new Error(data.error ?? "Notification failed");
      setNotice(
        data.queued
          ? "Queued K-1 Ready notification (IDs-only queue, no file attached)."
          : data.reason ?? "Notification already queued or sent."
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Notification failed");
    }
  }

  async function handleSoftDeleteDoc(docId: string) {
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/tax/documents/${encodeURIComponent(docId)}`, {
        method: "DELETE",
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error ?? "Soft delete failed");
      setNotice("Tax document soft-deleted (R2 ciphertext preserved for compliance retention).");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Soft delete failed");
    }
  }

  async function handleUpdateRequestStatus(reqId: string, status: "fulfilled" | "dismissed") {
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/tax/requests/${encodeURIComponent(reqId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error ?? "Update failed");
      setNotice(`Marked tax document request as ${status}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update request");
    }
  }

  async function handleTriggerBackup() {
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/admin/security/backups/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = (await res.json().catch(() => ({}))) as {
        error?: string;
        backup?: { manifestKey?: string; totalRows?: number };
      };
      if (!res.ok) throw new Error(data.error ?? "Backup failed (step-up required)");
      setNotice(
        `Off-site D1 JSONL backup complete (${data.backup?.totalRows ?? 0} rows -> ${
          data.backup?.manifestKey ?? "R2"
        }).`
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Backup failed");
    }
  }

  return (
    <div className="space-y-8">
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* 1. Bulk K-1 Upload with Browser-Side PDF.js Hint Extraction + Mandatory Human Confirmation */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">
              <Upload className="h-4 w-4 text-emerald-400" />
              Bulk K-1 Upload & Human-Confirmed Matching
            </h2>
            <p className="text-xs text-slate-400">
              PDFs are scanned locally in your browser via Web Worker (server never parses untrusted PDFs; only last-4 TIN &amp; name hints are sent for candidate ranking). Every match requires explicit human confirmation before encryption into private R2.
            </p>
          </div>
          <label className="cursor-pointer rounded-lg bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400">
            {scanningFiles ? "Scanning PDFs locally..." : "Select K-1 PDFs"}
            <input
              type="file"
              accept="application/pdf"
              multiple
              disabled={scanningFiles}
              onChange={(e) => {
                void handleSelectK1Files(e.target.files);
                e.target.value = "";
              }}
              className="hidden"
            />
          </label>
        </div>

        {stagedFiles.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <p className="text-xs text-slate-300">
                Staged files: {stagedFiles.length} · Confirmed ready:{" "}
                {
                  stagedFiles.filter(
                    (f) => f.uploadStatus === "pending" && f.confirmedByHuman && f.selectedProfileId
                  ).length
                }
              </p>
              <button
                type="button"
                onClick={() => void handleUploadAllConfirmed()}
                className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
              >
                Encrypt &amp; Upload All Confirmed
              </button>
            </div>

            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs text-slate-200">
                <thead className="bg-slate-950/80 text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-3 py-2">File &amp; Browser Hints</th>
                    <th className="px-3 py-2">Assigned Investor Profile</th>
                    <th className="px-3 py-2">Offering &amp; Year</th>
                    <th className="px-3 py-2">Confirm &amp; Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {stagedFiles.map((item) => (
                    <tr key={item.clientFileId} className="align-top">
                      <td className="px-3 py-2.5 space-y-1">
                        <p className="font-medium text-white">{item.file.name}</p>
                        <p className="text-[11px] text-slate-400">
                          Last-4: {item.hints.taxIdLast4 ?? "none"} · Name hint:{" "}
                          {item.hints.entityNameHint ?? "none"}
                        </p>
                        {item.candidates[0] && (
                          <p className="text-[11px] text-emerald-300">
                            Top match ({item.candidates[0].confidenceScore}%):{" "}
                            {item.candidates[0].matchReasons.join(", ")}
                          </p>
                        )}
                      </td>
                      <td className="px-3 py-2.5 space-y-1">
                        <select
                          value={item.selectedProfileId}
                          disabled={item.uploadStatus === "uploaded"}
                          onChange={(e) =>
                            updateStaged(item.clientFileId, {
                              selectedProfileId: e.target.value,
                              confirmedByHuman: false,
                            })
                          }
                          className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                        >
                          <option value="">-- Select Investor Profile --</option>
                          {item.candidates.length > 0 && (
                            <optgroup label="Ranked Candidates">
                              {item.candidates.map((c) => (
                                <option key={c.profileId} value={c.profileId}>
                                  [{c.confidenceScore}%] {c.legalName} (••{c.taxIdLast4 ?? "????"}) —{" "}
                                  {c.contactName}
                                </option>
                              ))}
                            </optgroup>
                          )}
                          <optgroup label="All Profiles">
                            {allProfiles.map((p) => (
                              <option key={p.id} value={p.id}>
                                {p.legal_name} ({p.profile_name} · ••{p.tax_id_last4 ?? "????"})
                              </option>
                            ))}
                          </optgroup>
                        </select>
                      </td>
                      <td className="px-3 py-2.5 space-y-1.5">
                        <select
                          value={item.selectedOfferingId}
                          disabled={item.uploadStatus === "uploaded"}
                          onChange={(e) =>
                            updateStaged(item.clientFileId, {
                              selectedOfferingId: e.target.value,
                              confirmedByHuman: false,
                            })
                          }
                          className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                        >
                          <option value="">Optional Offering</option>
                          {offerings.map((o) => (
                            <option key={o.id} value={o.id}>
                              {o.name}
                            </option>
                          ))}
                        </select>
                        <input
                          type="number"
                          min={2000}
                          max={2100}
                          value={item.taxYear}
                          disabled={item.uploadStatus === "uploaded"}
                          onChange={(e) =>
                            updateStaged(item.clientFileId, {
                              taxYear: Number(e.target.value) || taxYear,
                              confirmedByHuman: false,
                            })
                          }
                          className="w-24 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                        />
                      </td>
                      <td className="px-3 py-2.5 space-y-1.5">
                        {item.uploadStatus === "uploaded" ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Uploaded &amp; Encrypted
                          </span>
                        ) : (
                          <>
                            <label className="flex items-center gap-1.5 text-[11px] text-amber-200">
                              <input
                                type="checkbox"
                                checked={item.confirmedByHuman}
                                onChange={(e) =>
                                  updateStaged(item.clientFileId, {
                                    confirmedByHuman: e.target.checked,
                                  })
                                }
                              />
                              I verified this K-1 matches the selected profile
                            </label>
                            <label className="flex items-center gap-1.5 text-[11px] text-slate-300">
                              <input
                                type="checkbox"
                                checked={item.notifyInvestor}
                                onChange={(e) =>
                                  updateStaged(item.clientFileId, {
                                    notifyInvestor: e.target.checked,
                                  })
                                }
                              />
                              Queue K-1 Ready email (no attachment)
                            </label>
                            <button
                              type="button"
                              disabled={
                                !item.confirmedByHuman ||
                                !item.selectedProfileId ||
                                item.uploadStatus === "uploading"
                              }
                              onClick={() => void handleUploadSingleStaged(item)}
                              className="rounded bg-emerald-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950 disabled:opacity-40"
                            >
                              {item.uploadStatus === "uploading" ? "Encrypting..." : "Upload K-1"}
                            </button>
                            {item.uploadError && (
                              <p className="text-[11px] text-rose-300">{item.uploadError}</p>
                            )}
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* 2. Portfolio-Wide K-1 Delivery Tracker & Expected Delivery Dates */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <FileSpreadsheet className="h-4 w-4 text-emerald-400" />
            <h2 className="text-base font-semibold text-white">
              Portfolio-Wide K-1 Delivery Tracker ({taxYear})
            </h2>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <label className="text-slate-400">Tax Year:</label>
            <input
              type="number"
              min={2000}
              max={2100}
              value={taxYear}
              onChange={(e) => setTaxYear(Number(e.target.value) || defaultTaxYear)}
              className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
            />
          </div>
        </div>

        <form
          onSubmit={handleSaveExpectation}
          className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-5"
        >
          <select
            required
            value={expOfferingId}
            onChange={(e) => setExpOfferingId(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
          >
            <option value="">Set Expected Date for Offering...</option>
            {offerings.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
          <input
            type="date"
            value={expDate}
            onChange={(e) => setExpDate(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
          />
          <select
            value={expStatus}
            onChange={(e) =>
              setExpStatus(e.target.value as "pending" | "in_progress" | "ready" | "delayed")
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
          >
            <option value="pending">Pending</option>
            <option value="in_progress">In Progress</option>
            <option value="ready">Ready</option>
            <option value="delayed">Delayed</option>
          </select>
          <input
            type="text"
            placeholder="Optional note (e.g. CPA target)"
            value={expNotes}
            onChange={(e) => setExpNotes(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
          />
          <button
            type="submit"
            className="rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Save Expected Date
          </button>
        </form>

        {offeringSummaries.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-3">
            {offeringSummaries.map((s) => (
              <div
                key={s.offeringId}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-1 text-xs"
              >
                <p className="font-semibold text-white">{s.offeringName}</p>
                <p className="text-slate-400">
                  Expected: {s.expectation?.expectedDeliveryDate ?? "Not set"} (
                  {s.expectation?.status ?? "pending"})
                </p>
                <p className="text-emerald-300">
                  Uploaded: {s.uploadedCount}/{s.totalHoldings} · Notified: {s.notifiedCount} ·
                  Remaining: {s.missingCount}
                </p>
              </div>
            ))}
          </div>
        )}

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs text-slate-200">
            <thead className="bg-slate-950/80 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-3 py-2">Offering</th>
                <th className="px-3 py-2">Investor Profile</th>
                <th className="px-3 py-2">K-1 Status</th>
                <th className="px-3 py-2">Expected Date</th>
                <th className="px-3 py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {trackerRows.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-center text-slate-400">
                    No active holdings tracked for {taxYear}.
                  </td>
                </tr>
              ) : (
                trackerRows.map((row) => (
                  <tr key={row.holdingId}>
                    <td className="px-3 py-2 font-medium text-white">{row.offeringName}</td>
                    <td className="px-3 py-2">
                      {row.legalName}{" "}
                      <span className="text-slate-400">
                        (••{row.taxIdLast4 ?? "????"} · {row.contactName})
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                          row.k1Status === "notified"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : row.k1Status === "uploaded"
                              ? "bg-sky-500/20 text-sky-300"
                              : row.k1Status === "expected"
                                ? "bg-amber-500/20 text-amber-300"
                                : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {row.k1Status}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-slate-400">{row.expectedDeliveryDate ?? "—"}</td>
                    <td className="px-3 py-2">
                      {row.documentId ? (
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() =>
                              setPreviewDoc({
                                id: row.documentId!,
                                title: row.documentTitle ?? `${taxYear} Schedule K-1`,
                              })
                            }
                            className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                          >
                            <Eye className="h-3.5 w-3.5" /> Preview
                          </button>
                          <a
                            href={`/api/documents/${encodeURIComponent(row.documentId)}/download`}
                            className="inline-flex items-center gap-1 text-slate-300 hover:text-white"
                          >
                            <Download className="h-3.5 w-3.5" /> Download
                          </a>
                          <button
                            type="button"
                            onClick={() => void handleNotifyInvestor(row.documentId!)}
                            className="inline-flex items-center gap-1 text-sky-300 hover:underline"
                          >
                            <Send className="h-3.5 w-3.5" /> Notify
                          </button>
                          {userRole === "sponsor_admin" && (
                            <button
                              type="button"
                              onClick={() => void handleSoftDeleteDoc(row.documentId!)}
                              className="inline-flex items-center gap-1 text-rose-400 hover:underline"
                            >
                              <Trash2 className="h-3.5 w-3.5" /> Soft Delete
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500">Awaiting upload</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Investor Tax Document Requests */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <h2 className="text-base font-semibold text-white">Investor Tax Document Requests</h2>
        {requests.length === 0 ? (
          <p className="text-xs text-slate-400">No investor tax document requests submitted yet.</p>
        ) : (
          <div className="divide-y divide-slate-800 rounded-lg border border-slate-800">
            {requests.map((r) => (
              <div
                key={r.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div className="space-y-0.5">
                  <p className="font-medium text-white">
                    {r.tax_year} {r.document_type} · {r.legal_name}{" "}
                    {r.offering_name ? `(${r.offering_name})` : ""}
                  </p>
                  <p className="text-slate-400">
                    Requested by {r.requester_name} ({r.requester_email}) · Status: {r.status}
                  </p>
                  {r.notes && <p className="text-slate-300">Note: {r.notes}</p>}
                </div>
                {r.status === "open" && (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleUpdateRequestStatus(r.id, "fulfilled")}
                      className="rounded bg-emerald-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950"
                    >
                      Mark Fulfilled
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleUpdateRequestStatus(r.id, "dismissed")}
                      className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300"
                    >
                      Dismiss
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* 4. Off-Site R2 D1 Backups (sponsor_admin) */}
      {userRole === "sponsor_admin" && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                <Database className="h-4 w-4 text-emerald-400" />
                Off-Site D1 JSONL Backups (Locked R2)
              </h2>
              <p className="text-xs text-slate-400">
                Daily 03:00 UTC off-site compliance copies to private R2 (`backups/YYYY-MM-DD/...`). Use Cloudflare D1 Time Travel for consistent point-in-time transactional restore.
              </p>
            </div>
            <button
              type="button"
              disabled={!stepUpValid}
              onClick={() => void handleTriggerBackup()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 disabled:opacity-40"
            >
              <HardDriveDownload className="h-3.5 w-3.5" />
              {stepUpValid ? "Run Off-Site Backup Now" : "Step-Up Required to Run Backup"}
            </button>
          </div>

          {backups.length === 0 ? (
            <p className="text-xs text-slate-400">No off-site backup runs recorded yet.</p>
          ) : (
            <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 text-xs">
              {backups.slice(0, 10).map((b) => (
                <div key={b.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                  <div>
                    <p className="font-medium text-white">
                      {b.started_at.slice(0, 19).replace("T", " ")} UTC ({b.trigger_type}) ·{" "}
                      <span className={b.status === "completed" ? "text-emerald-400" : "text-rose-400"}>
                        {b.status}
                      </span>
                    </p>
                    <p className="text-[11px] text-slate-400">
                      {b.manifest_key ?? b.r2_prefix} · {b.table_count} tables · {b.total_rows} rows ·{" "}
                      {Math.round(b.total_bytes / 1024)} KiB
                    </p>
                  </div>
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {previewDoc && (
        <PdfCanvasPreview
          documentId={previewDoc.id}
          title={previewDoc.title}
          onClose={() => setPreviewDoc(null)}
        />
      )}
    </div>
  );
}
