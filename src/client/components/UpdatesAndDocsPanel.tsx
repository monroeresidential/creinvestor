import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertTriangle, Download, Eye, FileLock2, Mail, Send, Upload } from "lucide-react";
import { PdfCanvasPreview } from "./PdfCanvasPreview";

interface OfferingOption {
  id: string;
  name: string;
}

interface TagOption {
  id: string;
  name: string;
}

interface DocRow {
  id: string;
  category: string;
  title: string;
  filename: string;
  content_type: string;
  plaintext_size_bytes: number;
  offering_name: string | null;
  profile_name: string | null;
  created_at: string;
}

interface UpdateRow {
  id: string;
  title: string;
  subject: string;
  audience_type: string;
  offering_name: string | null;
  tag_name: string | null;
  include_performance_summary: number;
  email_delivery_mode: string;
  status: string;
  published_at: string | null;
  total_deliveries: number;
  sent_count: number;
  queued_count: number;
  deferred_count: number;
  suppressed_count: number;
  failed_count: number;
}

interface EmailHealth {
  senderEmailConfigured: boolean;
  emailPreviewOffConfirmed: boolean;
  degradedAt: string | null;
  degradedReason: string | null;
}

interface UpdatesAndDocsPanelProps {
  userRole: string;
  offerings: OfferingOption[];
  tags: TagOption[];
}

export function UpdatesAndDocsPanel({ userRole, offerings, tags }: UpdatesAndDocsPanelProps) {
  const [updates, setUpdates] = useState<UpdateRow[]>([]);
  const [emailHealth, setEmailHealth] = useState<EmailHealth | null>(null);
  const [docs, setDocs] = useState<DocRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [previewDoc, setPreviewDoc] = useState<{ id: string; title: string } | null>(null);

  // Composer state
  const [title, setTitle] = useState("");
  const [subject, setSubject] = useState("");
  const [bodyHtml, setBodyHtml] = useState("<p>Quarterly property update...</p>");
  const [audienceType, setAudienceType] = useState<"all_active" | "offering" | "tag">("all_active");
  const [offeringId, setOfferingId] = useState("");
  const [tagId, setTagId] = useState("");
  const [includePerf, setIncludePerf] = useState(false);
  const [deliveryMode, setDeliveryMode] = useState<"notification_only" | "full_body">(
    "notification_only"
  );
  const [selectedAttachmentIds, setSelectedAttachmentIds] = useState<string[]>([]);

  // Upload state
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadTitle, setUploadTitle] = useState("");
  const [uploadCategory, setUploadCategory] = useState("quarterly_report");
  const [uploadOfferingId, setUploadOfferingId] = useState("");

  const loadAll = useCallback(async () => {
    try {
      const [uRes, dRes] = await Promise.all([
        fetch("/api/updates"),
        fetch("/api/documents"),
      ]);
      if (uRes.ok) {
        const uData = (await uRes.json()) as { updates: UpdateRow[]; emailHealth: EmailHealth };
        setUpdates(uData.updates);
        setEmailHealth(uData.emailHealth);
      }
      if (dRes.ok) {
        const dData = (await dRes.json()) as { documents: DocRow[] };
        setDocs(dData.documents);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load updates & documents");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleSendTestEmail() {
    setError(null);
    setNotice(null);
    const res = await fetch("/api/admin/security/email/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const data = (await res.json().catch(() => ({}))) as {
      error?: string;
      sentTo?: string;
      warning?: string | null;
    };
    if (!res.ok) {
      setError(data.error ?? "Test email failed");
      await loadAll();
      return;
    }
    setNotice(
      `Test email sent to ${data.sentTo ?? "admin"}.${data.warning ? ` ${data.warning}` : ""}`
    );
    await loadAll();
  }

  async function handleCreateUpdate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const res = await fetch("/api/updates", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        subject,
        bodyHtml,
        audienceType,
        offeringId: audienceType === "offering" ? offeringId || null : null,
        tagId: audienceType === "tag" ? tagId || null : null,
        includePerformanceSummary: includePerf,
        emailDeliveryMode: deliveryMode,
        attachmentDocIds: selectedAttachmentIds,
      }),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Failed to save draft update");
      return;
    }
    setTitle("");
    setSubject("");
    setBodyHtml("<p></p>");
    setSelectedAttachmentIds([]);
    setNotice("Draft update saved (HTML sanitized with strict allowlist).");
    await loadAll();
  }

  async function handlePublishUpdate(updateId: string) {
    setError(null);
    setNotice(null);
    const res = await fetch(`/api/updates/${updateId}/publish`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string; queuedCount?: number };
    if (!res.ok) {
      setError(data.error ?? "Failed to publish update");
      return;
    }
    setNotice(`Update published and queued ${data.queuedCount ?? 0} recipient deliveries.`);
    await loadAll();
  }

  async function handleUploadDocument(e: FormEvent) {
    e.preventDefault();
    if (!uploadFile) return;
    setError(null);
    setNotice(null);
    const fd = new FormData();
    fd.append("file", uploadFile);
    fd.append("title", uploadTitle.trim() || uploadFile.name);
    fd.append("category", uploadCategory);
    if (uploadOfferingId) fd.append("offeringId", uploadOfferingId);

    const res = await fetch("/api/documents", {
      method: "POST",
      body: fd,
    });
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      setError(data.error ?? "Encrypted upload failed");
      return;
    }
    setUploadFile(null);
    setUploadTitle("");
    setNotice("Document encrypted (CREE v1 AES-256-GCM) and uploaded to private R2.");
    await loadAll();
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/60 px-4 py-3 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Email Service Degraded & Email Preview OFF Warning Banner */}
      {emailHealth && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-950/30 px-4 py-3 text-xs">
          <div className="flex items-start gap-2.5 text-amber-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div className="space-y-0.5">
              {emailHealth.degradedAt && (
                <p className="font-semibold text-rose-300">
                  Email Service Degraded: {emailHealth.degradedReason ?? "Sender domain unavailable"}
                </p>
              )}
              {!emailHealth.emailPreviewOffConfirmed && (
                <p>
                  Security Reminder: Turn <strong>Email Preview OFF</strong> in Cloudflare Dashboard
                  &rarr; Email Service to disable 7-day dashboard retention of investor emails.
                </p>
              )}
              {emailHealth.emailPreviewOffConfirmed && !emailHealth.degradedAt && (
                <p className="text-emerald-300">
                  Cloudflare Email Service ready · Email Preview OFF confirmed.
                </p>
              )}
            </div>
          </div>
          {userRole === "sponsor_admin" && (
            <button
              type="button"
              onClick={() => void handleSendTestEmail()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-slate-950 px-3 py-1.5 font-medium text-amber-200 hover:bg-slate-900"
            >
              <Mail className="h-3.5 w-3.5" />
              Send Test Email
            </button>
          )}
        </div>
      )}

      {/* Sanitized Update Composer */}
      <form
        onSubmit={handleCreateUpdate}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4"
      >
        <h2 className="text-sm font-semibold text-white">Compose Investor Update</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          <input
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Update title (e.g. Q4 2026 Property Report)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
          />
          <input
            required
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder="Email subject line"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
          />
        </div>
        <textarea
          required
          rows={5}
          value={bodyHtml}
          onChange={(e) => setBodyHtml(e.target.value)}
          placeholder="Sanitized HTML (<p>, <strong>, <ul>, <li>, <a href='https://...'>)"
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white"
        />
        <div className="grid gap-3 sm:grid-cols-3">
          <select
            value={audienceType}
            onChange={(e) =>
              setAudienceType(e.target.value as "all_active" | "offering" | "tag")
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
          >
            <option value="all_active">Audience: All Active Investors</option>
            <option value="offering">Audience: Specific Offering</option>
            <option value="tag">Audience: Specific Tag</option>
          </select>
          {audienceType === "offering" && (
            <select
              required
              value={offeringId}
              onChange={(e) => setOfferingId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              <option value="">Select Offering...</option>
              {offerings.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </select>
          )}
          {audienceType === "tag" && (
            <select
              required
              value={tagId}
              onChange={(e) => setTagId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              <option value="">Select Tag...</option>
              {tags.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          )}
          <select
            value={deliveryMode}
            onChange={(e) =>
              setDeliveryMode(e.target.value as "notification_only" | "full_body")
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
          >
            <option value="notification_only">Email: Notification-Only (Recommended)</option>
            <option value="full_body">Email: Include Sanitized Full Body</option>
          </select>
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={includePerf}
            onChange={(e) => setIncludePerf(e.target.checked)}
          />
          Opt-in: Include per-investor position summary block (off by default)
        </label>
        <button
          type="submit"
          className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
        >
          Save Draft Update
        </button>
      </form>

      {/* Updates & Delivery Tracking */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <h3 className="text-sm font-semibold text-white">Updates &amp; Email Queue Status</h3>
        {updates.length === 0 && (
          <p className="text-xs text-slate-500">No investor updates created yet.</p>
        )}
        {updates.map((u) => (
          <div
            key={u.id}
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs"
          >
            <div>
              <p className="font-semibold text-white">{u.title}</p>
              <p className="text-slate-400">
                {u.audience_type}
                {u.offering_name ? ` (${u.offering_name})` : ""}
                {u.tag_name ? ` (${u.tag_name})` : ""} · {u.email_delivery_mode} ·{" "}
                <span className="uppercase">{u.status}</span>
              </p>
              {u.status === "published" && (
                <p className="mt-1 font-mono text-[11px] text-slate-300">
                  Sent: {u.sent_count} · Queued: {u.queued_count} · Deferred: {u.deferred_count} ·
                  Suppressed: {u.suppressed_count} · Failed: {u.failed_count}
                </p>
              )}
            </div>
            {u.status === "draft" && (
              <button
                type="button"
                onClick={() => void handlePublishUpdate(u.id)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400"
              >
                <Send className="h-3.5 w-3.5" />
                Publish &amp; Queue
              </button>
            )}
          </div>
        ))}
      </div>

      {/* Encrypted General Documents Vault */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex items-center gap-2">
          <FileLock2 className="h-4 w-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-white">
            Encrypted General Documents ({docs.length})
          </h3>
        </div>

        <form onSubmit={handleUploadDocument} className="grid gap-2 sm:grid-cols-5">
          <input
            type="file"
            required
            onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-300"
          />
          <input
            value={uploadTitle}
            onChange={(e) => setUploadTitle(e.target.value)}
            placeholder="Document Title"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
          />
          <select
            value={uploadCategory}
            onChange={(e) => setUploadCategory(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
          >
            <option value="quarterly_report">Quarterly Report</option>
            <option value="offering_memo">Offering Memo</option>
            <option value="operating_agreement">Operating Agreement</option>
            <option value="update_attachment">Update Attachment</option>
            <option value="general">General</option>
          </select>
          <select
            value={uploadOfferingId}
            onChange={(e) => setUploadOfferingId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
          >
            <option value="">No Offering Scope</option>
            {offerings.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
          >
            <Upload className="h-3.5 w-3.5" />
            Encrypt &amp; Upload
          </button>
        </form>

        <div className="space-y-2">
          {docs.map((d) => (
            <div
              key={d.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
            >
              <div>
                <p className="font-medium text-white">{d.title}</p>
                <p className="text-slate-400">
                  {d.filename} · {d.category} · {(d.plaintext_size_bytes / 1024).toFixed(1)} KiB
                </p>
              </div>
              <div className="flex items-center gap-2">
                {d.content_type === "application/pdf" && (
                  <button
                    type="button"
                    onClick={() => setPreviewDoc({ id: d.id, title: d.title })}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-emerald-300 hover:bg-slate-800"
                  >
                    <Eye className="h-3 w-3" /> Preview
                  </button>
                )}
                <a
                  href={`/api/documents/${encodeURIComponent(d.id)}/download`}
                  className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                >
                  <Download className="h-3 w-3" /> Download
                </a>
              </div>
            </div>
          ))}
        </div>
      </div>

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
