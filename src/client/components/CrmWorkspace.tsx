import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Building2,
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  FileSpreadsheet,
  Kanban,
  Layers,
  ListChecks,
  Mail,
  Plus,
  Search,
  Send,
  Table2,
  Tag,
  Upload,
  Users,
} from "lucide-react";
import { DealRoomsSponsorPanel } from "./DealRoomsSponsorPanel";
import { SponsorBankVerifications } from "./SponsorBankVerifications";
import { TaxCenterPanel } from "./TaxCenterPanel";
import { UpdatesAndDocsPanel } from "./UpdatesAndDocsPanel";
import { WaterfallsAndOpsPanel } from "./WaterfallsAndOpsPanel";

interface CrmWorkspaceProps {
  userRole: string;
  stepUpValid: boolean;
}

interface CrmTag {
  id: string;
  name: string;
  color: string;
  contact_count?: number;
}

interface ContactSummary {
  id: string;
  first_name: string;
  last_name: string;
  full_name: string;
  email: string;
  phone: string | null;
  company: string | null;
  title: string | null;
  status: string;
  lead_source: string | null;
  utm_source: string | null;
  utm_campaign: string | null;
  investment_capacity_cents: number | null;
  aum_cents: number;
  profile_count: number;
  effective_accreditation_status: string | null;
  latest_acc_rule_type: string | null;
  tags: CrmTag[];
  notes: string | null;
}

interface InvestorProfileSummary {
  id: string;
  contact_id: string;
  profile_name: string;
  entity_type: string;
  legal_name: string;
  tax_id_type: string | null;
  tax_id_last4: string | null;
  has_tax_id: number;
  distribution_preference: string;
}

interface AccreditationRow {
  id: string;
  rule_type: string;
  status: string;
  effective_status: string | null;
  verifier_name: string | null;
  expires_at: string | null;
  created_at: string;
}

interface ActivityRow {
  id: string;
  activity_type: string;
  subject: string;
  body: string | null;
  occurred_at: string;
  created_by_name: string | null;
}

interface ContactDetailResponse {
  contact: ContactSummary;
  aumCents: number;
  profiles: InvestorProfileSummary[];
  accreditations: AccreditationRow[];
  tags: CrmTag[];
  tasks: TaskRow[];
  activities: ActivityRow[];
  holdings: HoldingRow[];
}

interface PipelineEntry {
  id: string;
  pipeline_id: string;
  stage_id: string;
  contact_id: string;
  contact_name: string;
  contact_email: string;
  contact_company: string | null;
  offering_name: string | null;
  target_commitment_cents: number | null;
  notes: string | null;
}

interface PipelineStage {
  id: string;
  name: string;
  position: number;
  color: string;
  entries: PipelineEntry[];
}

interface PipelineData {
  id: string;
  name: string;
  description: string | null;
  stages: PipelineStage[];
}

interface TaskRow {
  id: string;
  contact_id: string | null;
  contact_name: string | null;
  title: string;
  description: string | null;
  status: string;
  priority: string;
  due_at: string | null;
}

interface OfferingRow {
  id: string;
  name: string;
  slug: string;
  asset_type: string | null;
  location: string | null;
  status: string;
  offering_rule: string;
  target_raise_cents: number | null;
  total_committed_cents: number;
  total_funded_cents: number;
  investor_count: number;
}

interface HoldingRow {
  id: string;
  offering_id: string;
  offering_name: string;
  profile_id: string;
  profile_name: string;
  contact_name?: string;
  status: string;
  committed_cents: number;
  funded_cents: number;
  ownership_bps: number | null;
}

interface TransactionRow {
  id: string;
  holding_id: string;
  offering_name: string;
  profile_name: string;
  contact_name: string;
  tx_type: string;
  amount_cents: number;
  effective_date: string;
  status: string;
  reference: string | null;
  memo: string | null;
}

function formatMoney(cents: number | null | undefined): string {
  if (cents === null || cents === undefined) return "—";
  const neg = cents < 0;
  const abs = Math.abs(cents);
  const dollars = Math.floor(abs / 100).toLocaleString("en-US");
  const rem = String(abs % 100).padStart(2, "0");
  return `${neg ? "-" : ""}$${dollars}.${rem}`;
}

function parseDollarsInput(raw: string): number | null {
  const cleaned = raw.trim().replace(/[$,\s]/g, "");
  if (!cleaned) return null;
  const match = /^(-?)(\d+)(?:\.(\d{1,2}))?$/.exec(cleaned);
  if (!match) return null;
  const neg = match[1] === "-";
  const whole = Number(match[2]!);
  const frac = Number((match[3] ?? "").padEnd(2, "0"));
  const absCents = whole * 100 + frac;
  if (!Number.isSafeInteger(absCents)) return null;
  return neg ? (absCents === 0 ? 0 : -absCents) : absCents;
}

async function apiRequest<T>(
  url: string,
  options?: { method?: string; body?: Record<string, unknown> }
): Promise<T> {
  const res = await fetch(url, {
    method: options?.method ?? "GET",
    headers: options?.body ? { "Content-Type": "application/json" } : undefined,
    body: options?.body ? JSON.stringify(options.body) : undefined,
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new Error(data.error ?? `Request failed (${res.status})`);
  }
  return data;
}

type WorkspaceTab =
  | "directory"
  | "pipelines"
  | "tasks"
  | "ledger"
  | "deal_rooms"
  | "waterfalls"
  | "updates"
  | "tax";

export function CrmWorkspace({ userRole, stepUpValid }: CrmWorkspaceProps) {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("directory");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Directory & filter state
  const [contacts, setContacts] = useState<ContactSummary[]>([]);
  const [tags, setTags] = useState<CrmTag[]>([]);
  const [searchQ, setSearchQ] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [tagFilter, setTagFilter] = useState("");
  const [accFilter, setAccFilter] = useState("");
  const [minCapFilter, setMinCapFilter] = useState("");
  const [minAumFilter, setMinAumFilter] = useState("");
  const [utmFilter, setUtmFilter] = useState("");

  // Selected contact detail
  const [selectedContactId, setSelectedContactId] = useState<string | null>(null);
  const [contactDetail, setContactDetail] = useState<ContactDetailResponse | null>(null);
  const [revealedTins, setRevealedTins] = useState<Record<string, string>>({});

  // Create contact / tag / CSV modal toggles
  const [showNewContact, setShowNewContact] = useState(false);
  const [showContactCsvImport, setShowContactCsvImport] = useState(false);
  const [contactCsvText, setContactCsvText] = useState(
    "first_name,last_name,email,company,status,investment_capacity_dollars,utm_source\n"
  );
  const [newTagName, setNewTagName] = useState("");
  const [newContact, setNewContact] = useState({
    firstName: "",
    lastName: "",
    email: "",
    company: "",
    phone: "",
    status: "lead",
    leadSource: "",
    utmSource: "",
    utmCampaign: "",
    capacityDollars: "",
    notes: "",
  });

  // New Profile / Accreditation / Activity forms
  const [newProfile, setNewProfile] = useState({
    profileName: "",
    entityType: "llc",
    legalName: "",
    taxIdType: "ein",
    taxId: "",
  });
  const [newAcc, setNewAcc] = useState({
    ruleType: "506c_verified",
    status: "verified",
    verifierName: "",
    expiresDate: "",
  });
  const [newActivity, setNewActivity] = useState({
    activityType: "note",
    subject: "",
    body: "",
  });

  // Pipelines state
  const [pipelines, setPipelines] = useState<PipelineData[]>([]);
  const [pipelineView, setPipelineView] = useState<"kanban" | "table">("kanban");
  const [newEntry, setNewEntry] = useState({
    contactId: "",
    stageId: "",
    offeringId: "",
    targetDollars: "",
  });

  // Tasks state
  const [tasks, setTasks] = useState<TaskRow[]>([]);
  const [taskStatusFilter, setTaskStatusFilter] = useState("open");
  const [newTask, setNewTask] = useState({
    title: "",
    contactId: "",
    priority: "normal",
    dueDate: "",
  });

  // Offerings & Ledger state
  const [offerings, setOfferings] = useState<OfferingRow[]>([]);
  const [holdings, setHoldings] = useState<HoldingRow[]>([]);
  const [transactions, setTransactions] = useState<TransactionRow[]>([]);
  const [allProfiles, setAllProfiles] = useState<Array<{ id: string; label: string }>>([]);
  const [newOffering, setNewOffering] = useState({
    name: "",
    slug: "",
    assetType: "Multifamily",
    location: "",
    offeringRule: "506b",
    targetRaiseDollars: "",
  });
  const [newHolding, setNewHolding] = useState({
    offeringId: "",
    profileId: "",
    committedDollars: "",
  });
  const [newTx, setNewTx] = useState({
    holdingId: "",
    txType: "contribution",
    amountDollars: "",
    effectiveDate: new Date().toISOString().slice(0, 10),
    reference: "",
    memo: "",
  });
  const [showTxCsvImport, setShowTxCsvImport] = useState(false);
  const [txCsvText, setTxCsvText] = useState(
    "holding_id,tx_type,amount_dollars,effective_date,reference,memo\n"
  );

  const buildFilterQuery = useCallback(() => {
    const params = new URLSearchParams();
    if (searchQ.trim()) params.set("q", searchQ.trim());
    if (statusFilter) params.set("status", statusFilter);
    if (tagFilter) params.set("tagId", tagFilter);
    if (accFilter) params.set("accreditationStatus", accFilter);
    if (utmFilter.trim()) params.set("utmSource", utmFilter.trim());
    const minCap = parseDollarsInput(minCapFilter);
    if (minCap !== null && minCap >= 0) params.set("minCapacityCents", String(minCap));
    const minAum = parseDollarsInput(minAumFilter);
    if (minAum !== null && minAum >= 0) params.set("minAumCents", String(minAum));
    return params.toString();
  }, [searchQ, statusFilter, tagFilter, accFilter, utmFilter, minCapFilter, minAumFilter]);

  const loadDirectory = useCallback(async () => {
    try {
      const qs = buildFilterQuery();
      const [cRes, tRes] = await Promise.all([
        apiRequest<{ contacts: ContactSummary[] }>(`/api/crm/contacts${qs ? `?${qs}` : ""}`),
        apiRequest<{ tags: CrmTag[] }>("/api/crm/tags"),
      ]);
      setContacts(cRes.contacts);
      setTags(tRes.tags);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load CRM directory");
    }
  }, [buildFilterQuery]);

  const loadContactDetail = useCallback(async (contactId: string) => {
    try {
      const detail = await apiRequest<ContactDetailResponse>(`/api/crm/contacts/${contactId}`);
      setContactDetail(detail);
      setRevealedTins({});
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load contact detail");
    }
  }, []);

  const loadPipelines = useCallback(async () => {
    try {
      const [pRes, oRes] = await Promise.all([
        apiRequest<{ pipelines: PipelineData[] }>("/api/crm/pipelines"),
        apiRequest<{ offerings: OfferingRow[] }>("/api/ledger/offerings"),
      ]);
      setPipelines(pRes.pipelines);
      setOfferings(oRes.offerings);
      const firstStageId = pRes.pipelines[0]?.stages[0]?.id ?? "";
      setNewEntry((prev) => ({ ...prev, stageId: prev.stageId || firstStageId }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load pipelines");
    }
  }, []);

  const loadTasks = useCallback(async () => {
    try {
      const qs = taskStatusFilter && taskStatusFilter !== "all" ? `?status=${taskStatusFilter}` : "";
      const res = await apiRequest<{ tasks: TaskRow[] }>(`/api/crm/tasks${qs}`);
      setTasks(res.tasks);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load tasks");
    }
  }, [taskStatusFilter]);

  const loadLedger = useCallback(async () => {
    try {
      const [oRes, hRes, txRes, pRes] = await Promise.all([
        apiRequest<{ offerings: OfferingRow[] }>("/api/ledger/offerings"),
        apiRequest<{ holdings: HoldingRow[] }>("/api/ledger/holdings"),
        apiRequest<{ transactions: TransactionRow[] }>("/api/ledger/transactions"),
        apiRequest<{
          profiles: Array<{ id: string; profile_name: string; contact_name: string }>;
        }>("/api/crm/profiles"),
      ]);
      setOfferings(oRes.offerings);
      setHoldings(hRes.holdings);
      setTransactions(txRes.transactions);
      setAllProfiles(
        pRes.profiles.map((p) => ({
          id: p.id,
          label: `${p.profile_name} (${p.contact_name})`,
        }))
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load ledger");
    }
  }, []);

  useEffect(() => {
    void loadDirectory();
  }, [loadDirectory]);

  useEffect(() => {
    if (activeTab === "pipelines") void loadPipelines();
    if (activeTab === "tasks") void loadTasks();
    if (activeTab === "ledger" || activeTab === "updates") void loadLedger();
  }, [activeTab, loadPipelines, loadTasks, loadLedger]);

  async function handleCreateContact(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const capCents = parseDollarsInput(newContact.capacityDollars);
      await apiRequest("/api/crm/contacts", {
        method: "POST",
        body: {
          firstName: newContact.firstName,
          lastName: newContact.lastName,
          email: newContact.email,
          company: newContact.company || null,
          phone: newContact.phone || null,
          status: newContact.status,
          leadSource: newContact.leadSource || null,
          utmSource: newContact.utmSource || null,
          utmCampaign: newContact.utmCampaign || null,
          investmentCapacityCents: capCents,
          notes: newContact.notes || null,
        },
      });
      setShowNewContact(false);
      setNewContact({
        firstName: "",
        lastName: "",
        email: "",
        company: "",
        phone: "",
        status: "lead",
        leadSource: "",
        utmSource: "",
        utmCampaign: "",
        capacityDollars: "",
        notes: "",
      });
      setNotice("Contact created.");
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create contact");
    }
  }

  async function handleInviteContact(contactId: string) {
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ emailSent: boolean }>(`/api/crm/contacts/${contactId}/invite`, {
        method: "POST",
        body: {},
      });
      setNotice(
        res.emailSent
          ? "Single-use LP portal invite email sent."
          : "Invite created, but transactional email could not be sent (check Email Service settings)."
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to invite contact");
    }
  }

  async function handleCreateTag(e: FormEvent) {
    e.preventDefault();
    if (!newTagName.trim()) return;
    setError(null);
    try {
      await apiRequest("/api/crm/tags", {
        method: "POST",
        body: { name: newTagName.trim() },
      });
      setNewTagName("");
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create tag");
    }
  }

  async function handleImportContactsCsv(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ importedCount: number; skippedCount: number }>(
        "/api/crm/contacts/import-csv",
        { method: "POST", body: { csv: contactCsvText } }
      );
      setNotice(`Imported ${res.importedCount} contacts (${res.skippedCount} skipped).`);
      setShowContactCsvImport(false);
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "CSV import failed");
    }
  }

  async function handleAddProfile(e: FormEvent) {
    e.preventDefault();
    if (!selectedContactId) return;
    setError(null);
    try {
      const created = await apiRequest<{ id: string }>(
        `/api/crm/contacts/${selectedContactId}/profiles`,
        {
          method: "POST",
          body: {
            profileName: newProfile.profileName,
            entityType: newProfile.entityType,
            legalName: newProfile.legalName,
          },
        }
      );
      if (newProfile.taxId.trim() && userRole === "sponsor_admin" && stepUpValid) {
        await apiRequest(`/api/crm/profiles/${created.id}/tax-id`, {
          method: "PUT",
          body: {
            taxId: newProfile.taxId.trim(),
            taxIdType: newProfile.taxIdType,
          },
        });
      }
      setNewProfile({
        profileName: "",
        entityType: "llc",
        legalName: "",
        taxIdType: "ein",
        taxId: "",
      });
      setNotice("Investor profile saved.");
      await loadContactDetail(selectedContactId);
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create profile");
    }
  }

  async function handleRevealTin(profileId: string) {
    setError(null);
    if (revealedTins[profileId]) {
      setRevealedTins((prev) => {
        const next = { ...prev };
        delete next[profileId];
        return next;
      });
      return;
    }
    try {
      const res = await apiRequest<{ taxIdFormatted: string }>(
        `/api/crm/profiles/${profileId}/reveal-tax-id`,
        { method: "POST", body: {} }
      );
      setRevealedTins((prev) => ({ ...prev, [profileId]: res.taxIdFormatted }));
      setNotice("Full Tax ID revealed and recorded in tamper-evident audit log.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reveal Tax ID");
    }
  }

  async function handleAddAccreditation(e: FormEvent) {
    e.preventDefault();
    if (!selectedContactId) return;
    setError(null);
    try {
      await apiRequest(`/api/crm/contacts/${selectedContactId}/accreditations`, {
        method: "POST",
        body: {
          ruleType: newAcc.ruleType,
          status: newAcc.status,
          verifierName: newAcc.verifierName || null,
          expiresAt: newAcc.expiresDate ? `${newAcc.expiresDate}T23:59:59.000Z` : null,
        },
      });
      setNewAcc({ ruleType: "506c_verified", status: "verified", verifierName: "", expiresDate: "" });
      await loadContactDetail(selectedContactId);
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save accreditation");
    }
  }

  async function handleLogActivity(e: FormEvent) {
    e.preventDefault();
    if (!selectedContactId) return;
    setError(null);
    try {
      await apiRequest(`/api/crm/contacts/${selectedContactId}/activities`, {
        method: "POST",
        body: {
          activityType: newActivity.activityType,
          subject: newActivity.subject,
          body: newActivity.body || null,
        },
      });
      setNewActivity({ activityType: "note", subject: "", body: "" });
      await loadContactDetail(selectedContactId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to log activity");
    }
  }

  async function handleAddPipelineEntry(e: FormEvent) {
    e.preventDefault();
    const activePipeline = pipelines[0];
    if (!activePipeline || !newEntry.contactId || !newEntry.stageId) return;
    setError(null);
    try {
      await apiRequest(`/api/crm/pipelines/${activePipeline.id}/entries`, {
        method: "POST",
        body: {
          contactId: newEntry.contactId,
          stageId: newEntry.stageId,
          offeringId: newEntry.offeringId || null,
          targetCommitmentCents: parseDollarsInput(newEntry.targetDollars),
        },
      });
      setNewEntry((prev) => ({ ...prev, contactId: "", targetDollars: "" }));
      await loadPipelines();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add pipeline entry");
    }
  }

  async function handleMoveStage(entryId: string, stageId: string) {
    setError(null);
    try {
      await apiRequest(`/api/crm/pipeline-entries/${entryId}`, {
        method: "PATCH",
        body: { stageId },
      });
      await loadPipelines();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to move stage");
    }
  }

  async function handleCreateTask(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest("/api/crm/tasks", {
        method: "POST",
        body: {
          title: newTask.title,
          contactId: newTask.contactId || null,
          priority: newTask.priority,
          dueAt: newTask.dueDate ? `${newTask.dueDate}T17:00:00.000Z` : null,
        },
      });
      setNewTask({ title: "", contactId: "", priority: "normal", dueDate: "" });
      await loadTasks();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create task");
    }
  }

  async function handleToggleTask(task: TaskRow) {
    setError(null);
    try {
      await apiRequest(`/api/crm/tasks/${task.id}`, {
        method: "PATCH",
        body: { status: task.status === "completed" ? "open" : "completed" },
      });
      await loadTasks();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update task");
    }
  }

  async function handleCreateOffering(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest("/api/ledger/offerings", {
        method: "POST",
        body: {
          name: newOffering.name,
          slug: newOffering.slug,
          assetType: newOffering.assetType || null,
          location: newOffering.location || null,
          offeringRule: newOffering.offeringRule,
          targetRaiseCents: parseDollarsInput(newOffering.targetRaiseDollars),
        },
      });
      setNewOffering({
        name: "",
        slug: "",
        assetType: "Multifamily",
        location: "",
        offeringRule: "506b",
        targetRaiseDollars: "",
      });
      setNotice("Offering created.");
      await loadLedger();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create offering");
    }
  }

  async function handleCreateHolding(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const committedCents = parseDollarsInput(newHolding.committedDollars);
      if (committedCents === null || committedCents < 0) {
        setError("Enter a valid committed dollar amount");
        return;
      }
      await apiRequest("/api/ledger/holdings", {
        method: "POST",
        body: {
          offeringId: newHolding.offeringId,
          profileId: newHolding.profileId,
          committedCents,
        },
      });
      setNewHolding({ offeringId: "", profileId: "", committedDollars: "" });
      setNotice("Holding created. Record funded contributions via the Transactions Ledger below.");
      await loadLedger();
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create holding");
    }
  }

  async function handleCreateTransaction(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const amountCents = parseDollarsInput(newTx.amountDollars);
      if (amountCents === null || amountCents === 0) {
        setError("Enter a valid non-zero dollar amount");
        return;
      }
      await apiRequest("/api/ledger/transactions", {
        method: "POST",
        body: {
          holdingId: newTx.holdingId,
          txType: newTx.txType,
          amountCents,
          effectiveDate: newTx.effectiveDate,
          reference: newTx.reference || null,
          memo: newTx.memo || null,
        },
      });
      setNewTx((prev) => ({ ...prev, amountDollars: "", reference: "", memo: "" }));
      setNotice("Ledger transaction recorded.");
      await loadLedger();
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to record transaction");
    }
  }

  async function handleImportTxCsv(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiRequest<{ importedCount: number; skippedCount: number }>(
        "/api/ledger/transactions/import-csv",
        { method: "POST", body: { csv: txCsvText } }
      );
      setNotice(`Imported ${res.importedCount} ledger entries (${res.skippedCount} skipped).`);
      setShowTxCsvImport(false);
      await loadLedger();
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Transaction CSV import failed");
    }
  }

  async function handleVoidTransaction(txId: string) {
    setError(null);
    try {
      await apiRequest(`/api/ledger/transactions/${txId}`, {
        method: "PATCH",
        body: { status: "voided" },
      });
      setNotice("Transaction voided and holding funded balance updated.");
      await loadLedger();
      await loadDirectory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to void transaction");
    }
  }

  const totalCapacityCents = contacts.reduce((acc, c) => acc + (c.investment_capacity_cents ?? 0), 0);
  const totalAumCents = contacts.reduce((acc, c) => acc + c.aum_cents, 0);
  const activeInvestorCount = contacts.filter((c) => c.status === "active_investor").length;
  const activePipeline = pipelines[0] ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <nav className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setActiveTab("directory")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "directory"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Users className="h-4 w-4" />
            Investor Directory
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("pipelines")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "pipelines"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Kanban className="h-4 w-4" />
            Pipelines
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("tasks")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "tasks"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <ListChecks className="h-4 w-4" />
            Tasks
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("ledger")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "ledger"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Layers className="h-4 w-4" />
            Offerings &amp; Ledger
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("deal_rooms")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "deal_rooms"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Building2 className="h-4 w-4" />
            Deal Rooms
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("waterfalls")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "waterfalls"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Table2 className="h-4 w-4" />
            Waterfalls &amp; Ops
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("updates")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "updates"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Mail className="h-4 w-4" />
            Updates &amp; Docs
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("tax")}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold ${
              activeTab === "tax"
                ? "bg-emerald-500 text-slate-950"
                : "border border-slate-800 bg-slate-900/70 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <FileSpreadsheet className="h-4 w-4" />
            Tax Center &amp; K-1s
          </button>
        </nav>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/60 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/60 px-4 py-3 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {/* ─────────────────────── DIRECTORY TAB ─────────────────────── */}
      {activeTab === "directory" && (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Filtered Contacts</p>
              <p className="mt-1 text-2xl font-semibold text-white">{contacts.length}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Active Investors</p>
              <p className="mt-1 text-2xl font-semibold text-emerald-400">{activeInvestorCount}</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Pipeline Capacity</p>
              <p className="mt-1 text-2xl font-semibold text-white">
                {formatMoney(totalCapacityCents)}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Funded AUM</p>
              <p className="mt-1 text-2xl font-semibold text-emerald-400">
                {formatMoney(totalAumCents)}
              </p>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setShowNewContact((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  <Plus className="h-3.5 w-3.5" />
                  New Contact
                </button>
                <button
                  type="button"
                  onClick={() => setShowContactCsvImport((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Import CSV
                </button>
                <a
                  href={`/api/crm/contacts/export.csv${buildFilterQuery() ? `?${buildFilterQuery()}` : ""}`}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export CSV (Safe)
                </a>
              </div>
              <form onSubmit={handleCreateTag} className="flex items-center gap-2">
                <Tag className="h-3.5 w-3.5 text-slate-400" />
                <input
                  type="text"
                  value={newTagName}
                  onChange={(e) => setNewTagName(e.target.value)}
                  placeholder="New tag..."
                  className="w-32 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
                />
                <button
                  type="submit"
                  className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                >
                  Add Tag
                </button>
              </form>
            </div>

            <div className="grid gap-2 sm:grid-cols-6">
              <div className="relative sm:col-span-2">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  value={searchQ}
                  onChange={(e) => setSearchQ(e.target.value)}
                  placeholder="Search name, email, company..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-white"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              >
                <option value="">All Statuses</option>
                <option value="lead">Lead</option>
                <option value="prospect">Prospect</option>
                <option value="active_investor">Active Investor</option>
                <option value="past_investor">Past Investor</option>
                <option value="inactive">Inactive</option>
              </select>
              <select
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              >
                <option value="">All Tags</option>
                {tags.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
              <select
                value={accFilter}
                onChange={(e) => setAccFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              >
                <option value="">All Accreditations</option>
                <option value="verified">Verified</option>
                <option value="pending">Pending</option>
                <option value="expired">Expired</option>
              </select>
              <input
                type="text"
                value={utmFilter}
                onChange={(e) => setUtmFilter(e.target.value)}
                placeholder="UTM Source..."
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={minCapFilter}
                onChange={(e) => setMinCapFilter(e.target.value)}
                placeholder="Min Capacity ($)"
                className="w-36 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
              />
              <input
                type="text"
                value={minAumFilter}
                onChange={(e) => setMinAumFilter(e.target.value)}
                placeholder="Min Funded AUM ($)"
                className="w-40 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
              />
              <button
                type="button"
                onClick={() => {
                  setSearchQ("");
                  setStatusFilter("");
                  setTagFilter("");
                  setAccFilter("");
                  setUtmFilter("");
                  setMinCapFilter("");
                  setMinAumFilter("");
                }}
                className="text-xs text-slate-400 hover:text-white"
              >
                Reset Filters
              </button>
            </div>
          </div>

          {showNewContact && (
            <form
              onSubmit={handleCreateContact}
              className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4"
            >
              <h3 className="text-sm font-semibold text-white">Add Contact / Investor</h3>
              <div className="grid gap-3 sm:grid-cols-3">
                <input
                  required
                  value={newContact.firstName}
                  onChange={(e) => setNewContact((p) => ({ ...p, firstName: e.target.value }))}
                  placeholder="First Name"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <input
                  required
                  value={newContact.lastName}
                  onChange={(e) => setNewContact((p) => ({ ...p, lastName: e.target.value }))}
                  placeholder="Last Name"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <input
                  required
                  type="email"
                  value={newContact.email}
                  onChange={(e) => setNewContact((p) => ({ ...p, email: e.target.value }))}
                  placeholder="Email"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <input
                  value={newContact.company}
                  onChange={(e) => setNewContact((p) => ({ ...p, company: e.target.value }))}
                  placeholder="Company / Family Office"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <select
                  value={newContact.status}
                  onChange={(e) => setNewContact((p) => ({ ...p, status: e.target.value }))}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                >
                  <option value="lead">Lead</option>
                  <option value="prospect">Prospect</option>
                  <option value="active_investor">Active Investor</option>
                </select>
                <input
                  value={newContact.capacityDollars}
                  onChange={(e) => setNewContact((p) => ({ ...p, capacityDollars: e.target.value }))}
                  placeholder="Est. Capacity ($ e.g. 250000)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <input
                  value={newContact.leadSource}
                  onChange={(e) => setNewContact((p) => ({ ...p, leadSource: e.target.value }))}
                  placeholder="Lead Source (e.g. Referral)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <input
                  value={newContact.utmSource}
                  onChange={(e) => setNewContact((p) => ({ ...p, utmSource: e.target.value }))}
                  placeholder="UTM Source"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
                <input
                  value={newContact.utmCampaign}
                  onChange={(e) => setNewContact((p) => ({ ...p, utmCampaign: e.target.value }))}
                  placeholder="UTM Campaign"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
              </div>
              <div className="flex gap-2">
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  Save Contact
                </button>
                <button
                  type="button"
                  onClick={() => setShowNewContact(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {showContactCsvImport && (
            <form
              onSubmit={handleImportContactsCsv}
              className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-3"
            >
              <h3 className="text-sm font-semibold text-white">Import Contacts CSV</h3>
              <textarea
                rows={5}
                value={contactCsvText}
                onChange={(e) => setContactCsvText(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-white"
              />
              <div className="flex gap-2">
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950"
                >
                  Run Import
                </button>
                <button
                  type="button"
                  onClick={() => setShowContactCsvImport(false)}
                  className="rounded-lg border border-slate-700 px-4 py-1.5 text-xs text-slate-300"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          <div className="grid gap-6 lg:grid-cols-3">
            <div className="lg:col-span-2 overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/50">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Investor</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-3 py-3">Accreditation</th>
                    <th className="px-3 py-3 text-right">Capacity</th>
                    <th className="px-3 py-3 text-right">Funded AUM</th>
                    <th className="px-3 py-3">UTM</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {contacts.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                        No contacts match the current filters.
                      </td>
                    </tr>
                  )}
                  {contacts.map((ct) => (
                    <tr
                      key={ct.id}
                      onClick={() => {
                        setSelectedContactId(ct.id);
                        void loadContactDetail(ct.id);
                      }}
                      className={`cursor-pointer hover:bg-slate-800/40 ${
                        selectedContactId === ct.id ? "bg-emerald-500/10" : ""
                      }`}
                    >
                      <td className="px-4 py-3">
                        <p className="font-medium text-white">{ct.full_name}</p>
                        <p className="text-slate-400">
                          {ct.email}
                          {ct.company ? ` · ${ct.company}` : ""}
                        </p>
                        {ct.tags.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {ct.tags.map((t) => (
                              <span
                                key={t.id}
                                className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-emerald-300"
                              >
                                {t.name}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <span className="rounded-full border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-200">
                          {ct.status}
                        </span>
                      </td>
                      <td className="px-3 py-3 text-slate-300">
                        {ct.effective_accreditation_status ?? "—"}
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-slate-200">
                        {formatMoney(ct.investment_capacity_cents)}
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-emerald-300">
                        {formatMoney(ct.aum_cents)}
                      </td>
                      <td className="px-3 py-3 text-slate-400">{ct.utm_source ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Contact Detail Side Panel */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-5">
              {!contactDetail ? (
                <p className="py-12 text-center text-xs text-slate-500">
                  Select a contact to view multi-entity profiles, encrypted TINs, accreditations, and
                  activity timeline.
                </p>
              ) : (
                <>
                  <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
                    <div>
                      <h3 className="text-base font-semibold text-white">
                        {contactDetail.contact.full_name}
                      </h3>
                      <p className="text-xs text-slate-400">{contactDetail.contact.email}</p>
                      <p className="mt-1 text-xs text-emerald-400">
                        Funded AUM: {formatMoney(contactDetail.aumCents)}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleInviteContact(contactDetail.contact.id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] text-emerald-300 hover:bg-slate-800"
                    >
                      <Send className="h-3 w-3" /> Invite LP
                    </button>
                  </div>

                  {/* Multi-Entity Profiles + Audited Step-Up TIN Reveal */}
                  <div className="space-y-3">
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Investment Profiles ({contactDetail.profiles.length})
                    </h4>
                    {contactDetail.profiles.map((p) => (
                      <div
                        key={p.id}
                        className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-white">{p.profile_name}</span>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-300">
                            {p.entity_type}
                          </span>
                        </div>
                        <p className="text-slate-400">Legal: {p.legal_name}</p>
                        <div className="flex items-center justify-between pt-1">
                          <span className="font-mono text-slate-300">
                            {p.has_tax_id
                              ? revealedTins[p.id]
                                ? `${(p.tax_id_type ?? "tin").toUpperCase()}: ${revealedTins[p.id]}`
                                : `${(p.tax_id_type ?? "tin").toUpperCase()}: •••-••-${p.tax_id_last4 ?? "????"}`
                              : "No TIN on file"}
                          </span>
                          {p.has_tax_id === 1 && userRole === "sponsor_admin" && (
                            <button
                              type="button"
                              onClick={() => void handleRevealTin(p.id)}
                              disabled={!stepUpValid && !revealedTins[p.id]}
                              className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] text-emerald-300 hover:bg-slate-800 disabled:opacity-50"
                            >
                              {revealedTins[p.id] ? (
                                <>
                                  <EyeOff className="h-3 w-3" /> Hide
                                </>
                              ) : (
                                <>
                                  <Eye className="h-3 w-3" />{" "}
                                  {stepUpValid ? "Reveal TIN" : "Step-Up Required"}
                                </>
                              )}
                            </button>
                          )}
                        </div>
                      </div>
                    ))}

                    <form onSubmit={handleAddProfile} className="space-y-2 rounded-lg border border-slate-800 p-3">
                      <p className="text-[11px] font-medium text-slate-300">Add Entity Profile</p>
                      <input
                        required
                        value={newProfile.profileName}
                        onChange={(e) => setNewProfile((p) => ({ ...p, profileName: e.target.value }))}
                        placeholder="Display name (e.g. Family Trust)"
                        className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                      />
                      <div className="grid grid-cols-2 gap-2">
                        <select
                          value={newProfile.entityType}
                          onChange={(e) => setNewProfile((p) => ({ ...p, entityType: e.target.value }))}
                          className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
                        >
                          <option value="individual">Individual</option>
                          <option value="joint">Joint</option>
                          <option value="llc">LLC</option>
                          <option value="lp">LP</option>
                          <option value="trust">Trust</option>
                          <option value="sdira">SDIRA</option>
                          <option value="corp">Corp</option>
                        </select>
                        <input
                          required
                          value={newProfile.legalName}
                          onChange={(e) => setNewProfile((p) => ({ ...p, legalName: e.target.value }))}
                          placeholder="Legal Name"
                          className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                        />
                      </div>
                      {userRole === "sponsor_admin" && stepUpValid && (
                        <div className="grid grid-cols-3 gap-2">
                          <select
                            value={newProfile.taxIdType}
                            onChange={(e) => setNewProfile((p) => ({ ...p, taxIdType: e.target.value }))}
                            className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
                          >
                            <option value="ein">EIN</option>
                            <option value="ssn">SSN</option>
                          </select>
                          <input
                            value={newProfile.taxId}
                            onChange={(e) => setNewProfile((p) => ({ ...p, taxId: e.target.value }))}
                            placeholder="9-digit TIN (admin step-up)"
                            className="col-span-2 rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                          />
                        </div>
                      )}
                      <button
                        type="submit"
                        className="w-full rounded bg-emerald-500/90 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                      >
                        Save Profile
                      </button>
                    </form>
                  </div>

                  {/* Accreditations */}
                  <div className="space-y-2 border-t border-slate-800 pt-3">
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Accreditations ({contactDetail.accreditations.length})
                    </h4>
                    {contactDetail.accreditations.map((a) => (
                      <div key={a.id} className="rounded bg-slate-950/60 px-2.5 py-2 text-xs">
                        <span className="font-medium text-white">{a.rule_type}</span> ·{" "}
                        <span className="text-emerald-300">{a.effective_status ?? a.status}</span>
                        {a.expires_at && (
                          <span className="block text-[11px] text-slate-500">
                            Expires {a.expires_at.slice(0, 10)}
                          </span>
                        )}
                      </div>
                    ))}
                    <form onSubmit={handleAddAccreditation} className="grid grid-cols-2 gap-2">
                      <select
                        value={newAcc.ruleType}
                        onChange={(e) => setNewAcc((p) => ({ ...p, ruleType: e.target.value }))}
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                      >
                        <option value="506b_self_certified">506(b)</option>
                        <option value="506c_verified">506(c) Verified</option>
                        <option value="qualified_purchaser">Qualified Purchaser</option>
                      </select>
                      <input
                        type="date"
                        value={newAcc.expiresDate}
                        onChange={(e) => setNewAcc((p) => ({ ...p, expiresDate: e.target.value }))}
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                      />
                      <button
                        type="submit"
                        className="col-span-2 rounded border border-slate-700 py-1 text-xs text-slate-200 hover:bg-slate-800"
                      >
                        Record Accreditation
                      </button>
                    </form>
                  </div>

                  {/* Activity Timeline */}
                  <div className="space-y-2 border-t border-slate-800 pt-3">
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
                      Activity Timeline
                    </h4>
                    <form onSubmit={handleLogActivity} className="space-y-2">
                      <div className="flex gap-2">
                        <select
                          value={newActivity.activityType}
                          onChange={(e) =>
                            setNewActivity((p) => ({ ...p, activityType: e.target.value }))
                          }
                          className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                        >
                          <option value="note">Note</option>
                          <option value="call">Call</option>
                          <option value="email">Email</option>
                          <option value="meeting">Meeting</option>
                        </select>
                        <input
                          required
                          value={newActivity.subject}
                          onChange={(e) =>
                            setNewActivity((p) => ({ ...p, subject: e.target.value }))
                          }
                          placeholder="Activity summary..."
                          className="flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
                        />
                      </div>
                      <button
                        type="submit"
                        className="w-full rounded border border-slate-700 py-1 text-xs text-slate-200 hover:bg-slate-800"
                      >
                        Log Activity
                      </button>
                    </form>
                    <div className="max-h-48 space-y-2 overflow-y-auto pt-1">
                      {contactDetail.activities.map((act) => (
                        <div key={act.id} className="rounded bg-slate-950/60 px-2.5 py-2 text-xs">
                          <span className="uppercase text-[10px] text-emerald-400">
                            {act.activity_type}
                          </span>
                          <p className="text-slate-200">{act.subject}</p>
                          <p className="text-[10px] text-slate-500">
                            {act.occurred_at.slice(0, 10)}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ─────────────────────── PIPELINES TAB ─────────────────────── */}
      {activeTab === "pipelines" && activePipeline && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">{activePipeline.name}</h2>
              <p className="text-xs text-slate-400">{activePipeline.description}</p>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setPipelineView("kanban")}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  pipelineView === "kanban"
                    ? "bg-emerald-500 text-slate-950"
                    : "border border-slate-700 text-slate-300"
                }`}
              >
                <Kanban className="h-3.5 w-3.5" /> Kanban
              </button>
              <button
                type="button"
                onClick={() => setPipelineView("table")}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  pipelineView === "table"
                    ? "bg-emerald-500 text-slate-950"
                    : "border border-slate-700 text-slate-300"
                }`}
              >
                <Table2 className="h-3.5 w-3.5" /> Table
              </button>
            </div>
          </div>

          <form
            onSubmit={handleAddPipelineEntry}
            className="grid gap-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-5"
          >
            <select
              required
              value={newEntry.contactId}
              onChange={(e) => setNewEntry((p) => ({ ...p, contactId: e.target.value }))}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              <option value="">Select Contact...</option>
              {contacts.map((ct) => (
                <option key={ct.id} value={ct.id}>
                  {ct.full_name}
                </option>
              ))}
            </select>
            <select
              required
              value={newEntry.stageId}
              onChange={(e) => setNewEntry((p) => ({ ...p, stageId: e.target.value }))}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              {activePipeline.stages.map((st) => (
                <option key={st.id} value={st.id}>
                  {st.name}
                </option>
              ))}
            </select>
            <select
              value={newEntry.offeringId}
              onChange={(e) => setNewEntry((p) => ({ ...p, offeringId: e.target.value }))}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              <option value="">Any Offering</option>
              {offerings.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </select>
            <input
              value={newEntry.targetDollars}
              onChange={(e) => setNewEntry((p) => ({ ...p, targetDollars: e.target.value }))}
              placeholder="Target Commit ($)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            />
            <button
              type="submit"
              className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Add to Pipeline
            </button>
          </form>

          {pipelineView === "kanban" ? (
            <div className="grid gap-4 md:grid-cols-5">
              {activePipeline.stages.map((st) => (
                <div
                  key={st.id}
                  className="rounded-xl border border-slate-800 bg-slate-900/50 p-3 space-y-3"
                >
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                    <h3 className="text-xs font-semibold text-white">{st.name}</h3>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                      {st.entries.length}
                    </span>
                  </div>
                  <div className="space-y-2">
                    {st.entries.map((entry) => (
                      <div
                        key={entry.id}
                        className="rounded-lg border border-slate-800 bg-slate-950/80 p-2.5 text-xs space-y-1.5"
                      >
                        <p className="font-medium text-white">{entry.contact_name}</p>
                        {entry.offering_name && (
                          <p className="text-[11px] text-slate-400">{entry.offering_name}</p>
                        )}
                        <p className="font-mono text-emerald-300">
                          {formatMoney(entry.target_commitment_cents)}
                        </p>
                        <select
                          value={entry.stage_id}
                          onChange={(e) => void handleMoveStage(entry.id, e.target.value)}
                          className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
                        >
                          {activePipeline.stages.map((opt) => (
                            <option key={opt.id} value={opt.id}>
                              Move to: {opt.name}
                            </option>
                          ))}
                        </select>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/50">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Contact</th>
                    <th className="px-3 py-3">Stage</th>
                    <th className="px-3 py-3">Offering</th>
                    <th className="px-3 py-3 text-right">Target Commitment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {activePipeline.stages.flatMap((st) =>
                    st.entries.map((entry) => (
                      <tr key={entry.id}>
                        <td className="px-4 py-3 font-medium text-white">{entry.contact_name}</td>
                        <td className="px-3 py-3 text-slate-300">{st.name}</td>
                        <td className="px-3 py-3 text-slate-400">{entry.offering_name ?? "—"}</td>
                        <td className="px-3 py-3 text-right font-mono text-emerald-300">
                          {formatMoney(entry.target_commitment_cents)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ─────────────────────── TASKS TAB ─────────────────────── */}
      {activeTab === "tasks" && (
        <div className="space-y-5">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">Follow-Up Tasks</h2>
            <select
              value={taskStatusFilter}
              onChange={(e) => setTaskStatusFilter(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
            >
              <option value="open">Open</option>
              <option value="completed">Completed</option>
              <option value="all">All</option>
            </select>
          </div>

          <form
            onSubmit={handleCreateTask}
            className="grid gap-2 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-5"
          >
            <input
              required
              value={newTask.title}
              onChange={(e) => setNewTask((p) => ({ ...p, title: e.target.value }))}
              placeholder="Task title..."
              className="sm:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
            />
            <select
              value={newTask.contactId}
              onChange={(e) => setNewTask((p) => ({ ...p, contactId: e.target.value }))}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              <option value="">No Contact</option>
              {contacts.map((ct) => (
                <option key={ct.id} value={ct.id}>
                  {ct.full_name}
                </option>
              ))}
            </select>
            <input
              type="date"
              value={newTask.dueDate}
              onChange={(e) => setNewTask((p) => ({ ...p, dueDate: e.target.value }))}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            />
            <button
              type="submit"
              className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Add Task
            </button>
          </form>

          <div className="space-y-2">
            {tasks.map((task) => (
              <div
                key={task.id}
                className="flex items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3 text-xs"
              >
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => void handleToggleTask(task)}
                    className={`rounded-full p-1 ${
                      task.status === "completed" ? "text-emerald-400" : "text-slate-500 hover:text-white"
                    }`}
                  >
                    <CheckCircle2 className="h-4 w-4" />
                  </button>
                  <div>
                    <p
                      className={`font-medium ${
                        task.status === "completed" ? "line-through text-slate-500" : "text-white"
                      }`}
                    >
                      {task.title}
                    </p>
                    <p className="text-slate-400">
                      {task.contact_name ?? "General"} · Priority: {task.priority}
                      {task.due_at ? ` · Due ${task.due_at.slice(0, 10)}` : ""}
                    </p>
                  </div>
                </div>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                  {task.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ─────────────────────── OFFERINGS & LEDGER TAB ─────────────────────── */}
      {activeTab === "ledger" && (
        <div className="space-y-6">
          {/* Offerings */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
            <div className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-white">Offerings ({offerings.length})</h2>
            </div>

            {userRole === "sponsor_admin" && (
              <form onSubmit={handleCreateOffering} className="grid gap-2 sm:grid-cols-6">
                <input
                  required
                  value={newOffering.name}
                  onChange={(e) => setNewOffering((p) => ({ ...p, name: e.target.value }))}
                  placeholder="Offering Name"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                />
                <input
                  required
                  value={newOffering.slug}
                  onChange={(e) => setNewOffering((p) => ({ ...p, slug: e.target.value }))}
                  placeholder="slug-name"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                />
                <input
                  value={newOffering.location}
                  onChange={(e) => setNewOffering((p) => ({ ...p, location: e.target.value }))}
                  placeholder="Location"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                />
                <select
                  value={newOffering.offeringRule}
                  onChange={(e) => setNewOffering((p) => ({ ...p, offeringRule: e.target.value }))}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                >
                  <option value="506b">506(b)</option>
                  <option value="506c">506(c)</option>
                </select>
                <input
                  value={newOffering.targetRaiseDollars}
                  onChange={(e) =>
                    setNewOffering((p) => ({ ...p, targetRaiseDollars: e.target.value }))
                  }
                  placeholder="Target Raise ($)"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
                >
                  Create Offering
                </button>
              </form>
            )}

            <div className="grid gap-3 sm:grid-cols-3">
              {offerings.map((o) => (
                <div
                  key={o.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs space-y-1"
                >
                  <p className="font-semibold text-white">{o.name}</p>
                  <p className="text-slate-400">
                    {o.offering_rule.toUpperCase()} · {o.status} · {o.investor_count} LPs
                  </p>
                  <p className="font-mono text-emerald-300">
                    Funded: {formatMoney(o.total_funded_cents)} / Committed:{" "}
                    {formatMoney(o.total_committed_cents)}
                  </p>
                </div>
              ))}
            </div>
          </div>

          {/* Holdings */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
            <h2 className="text-sm font-semibold text-white">Investor Holdings ({holdings.length})</h2>
            <form onSubmit={handleCreateHolding} className="grid gap-2 sm:grid-cols-4">
              <select
                required
                value={newHolding.offeringId}
                onChange={(e) => setNewHolding((p) => ({ ...p, offeringId: e.target.value }))}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              >
                <option value="">Select Offering...</option>
                {offerings.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </select>
              <select
                required
                value={newHolding.profileId}
                onChange={(e) => setNewHolding((p) => ({ ...p, profileId: e.target.value }))}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              >
                <option value="">Select Profile...</option>
                {allProfiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
              <input
                required
                value={newHolding.committedDollars}
                onChange={(e) => setNewHolding((p) => ({ ...p, committedDollars: e.target.value }))}
                placeholder="Committed ($)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
              >
                Add Holding
              </button>
            </form>
          </div>

          {/* Transactions Ledger */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">
                Transactions Ledger ({transactions.length})
              </h2>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setShowTxCsvImport((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
                >
                  <Upload className="h-3.5 w-3.5" /> Import CSV
                </button>
                <a
                  href="/api/ledger/transactions/export.csv"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
                >
                  <Download className="h-3.5 w-3.5" /> Export Ledger CSV
                </a>
              </div>
            </div>

            {showTxCsvImport && (
              <form onSubmit={handleImportTxCsv} className="space-y-2 rounded-lg border border-slate-800 p-3">
                <textarea
                  rows={4}
                  value={txCsvText}
                  onChange={(e) => setTxCsvText(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-xs text-white"
                />
                <button
                  type="submit"
                  className="rounded bg-emerald-500 px-3 py-1 text-xs font-semibold text-slate-950"
                >
                  Import Transactions
                </button>
              </form>
            )}

            <form onSubmit={handleCreateTransaction} className="grid gap-2 sm:grid-cols-6">
              <select
                required
                value={newTx.holdingId}
                onChange={(e) => setNewTx((p) => ({ ...p, holdingId: e.target.value }))}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
              >
                <option value="">Select Holding...</option>
                {holdings.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.offering_name} — {h.profile_name}
                  </option>
                ))}
              </select>
              <select
                value={newTx.txType}
                onChange={(e) => setNewTx((p) => ({ ...p, txType: e.target.value }))}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-white"
              >
                <option value="contribution">Contribution</option>
                <option value="distribution">Distribution</option>
                <option value="return_of_capital">Return of Capital</option>
                <option value="preferred_return">Preferred Return</option>
                <option value="fee">Fee</option>
                <option value="adjustment">Adjustment</option>
              </select>
              <input
                required
                value={newTx.amountDollars}
                onChange={(e) => setNewTx((p) => ({ ...p, amountDollars: e.target.value }))}
                placeholder="Amount ($)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              />
              <input
                required
                type="date"
                value={newTx.effectiveDate}
                onChange={(e) => setNewTx((p) => ({ ...p, effectiveDate: e.target.value }))}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              />
              <input
                value={newTx.memo}
                onChange={(e) => setNewTx((p) => ({ ...p, memo: e.target.value }))}
                placeholder="Memo / Ref"
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
              >
                Record Entry
              </button>
            </form>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Date</th>
                    <th className="px-3 py-2">Offering</th>
                    <th className="px-3 py-2">Profile</th>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2 text-right">Amount</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {transactions.map((tx) => (
                    <tr key={tx.id}>
                      <td className="px-3 py-2 font-mono text-slate-300">{tx.effective_date}</td>
                      <td className="px-3 py-2 text-white">{tx.offering_name}</td>
                      <td className="px-3 py-2 text-slate-300">{tx.profile_name}</td>
                      <td className="px-3 py-2 text-slate-300">{tx.tx_type}</td>
                      <td className="px-3 py-2 text-right font-mono text-emerald-300">
                        {formatMoney(tx.amount_cents)}
                      </td>
                      <td className="px-3 py-2 text-slate-400">{tx.status}</td>
                      <td className="px-3 py-2 text-right">
                        {userRole === "sponsor_admin" && tx.status !== "voided" && (
                          <button
                            type="button"
                            onClick={() => void handleVoidTransaction(tx.id)}
                            className="text-rose-400 hover:underline"
                          >
                            Void
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <SponsorBankVerifications userRole={userRole} stepUpValid={stepUpValid} />
        </div>
      )}
      {activeTab === "deal_rooms" && (
        <DealRoomsSponsorPanel
          userRole={userRole}
          offerings={offerings}
          tags={tags}
          contacts={contacts.map((c) => ({ id: c.id, full_name: c.full_name, email: c.email }))}
        />
      )}
      {activeTab === "waterfalls" && (
        <WaterfallsAndOpsPanel userRole={userRole} stepUpValid={stepUpValid} offerings={offerings} />
      )}
      {activeTab === "updates" && (
        <UpdatesAndDocsPanel userRole={userRole} offerings={offerings} tags={tags} />
      )}
      {activeTab === "tax" && (
        <TaxCenterPanel userRole={userRole} stepUpValid={stepUpValid} offerings={offerings} />
      )}
    </div>
  );
}
