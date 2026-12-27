const API_BASE = (process.env.NEXT_PUBLIC_API_URL || "/api/v1").replace(/\/$/, "");
const DEFAULT_TIMEOUT_MS = 20_000;

export class ApiError extends Error {
  constructor(message, { status = 0, code = "api_error", requestId = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

async function request(path, options = {}) {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const isForm = typeof FormData !== "undefined" && options.body instanceof FormData;

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: controller.signal,
      headers: {
        ...(isForm ? {} : { "Content-Type": "application/json" }),
        ...(options.headers || {}),
      },
      cache: "no-store",
    });

    if (response.status === 204) return null;

    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = data?.message ?? data?.detail;
      const message = typeof detail === "string" ? detail : `API xatosi (${response.status})`;
      throw new ApiError(message, {
        status: response.status,
        code: data?.code || "api_error",
        requestId: data?.request_id || response.headers.get("x-request-id"),
      });
    }
    return data;
  } catch (error) {
    if (error?.name === "AbortError") {
      throw new ApiError("API javob berish vaqti tugadi.", { code: "timeout" });
    }
    if (error instanceof ApiError) throw error;
    throw new ApiError("Backend bilan aloqa o‘rnatilmadi.", { code: "network_error" });
  } finally {
    clearTimeout(timeout);
  }
}


const scanHeaders = () => {
  if (typeof window === "undefined") return {};
  let guest = localStorage.getItem("xq-guest-session");
  if (!guest) { guest = (globalThis.crypto?.randomUUID?.() || `guest-${Date.now()}-${Math.random().toString(36).slice(2)}`); localStorage.setItem("xq-guest-session", guest); }
  const token = localStorage.getItem("xq-access-token");
  return { "X-Guest-Session": guest, ...(token ? { Authorization: `Bearer ${token}` } : {}) };
};

export const scanUrl = (url, networkChecks = false) =>
  request("/scans/url", { method: "POST", headers: scanHeaders(), body: JSON.stringify({ url, network_checks: networkChecks }) });

export const scanMessage = (text, channel = "unknown") =>
  request("/scans/message", { method: "POST", headers: scanHeaders(), body: JSON.stringify({ text, channel }) });

export const scanEmail = (subject, body, sender = "", options = {}) =>
  request("/scans/email", { method: "POST", headers: scanHeaders(), body: JSON.stringify({ subject, body, sender, ...options }) });

export const scanUniversal = (content, kind = "auto") =>
  request("/scans/universal", { method: "POST", headers: scanHeaders(), body: JSON.stringify({ content, kind }) });

export const scanFile = (file) => {
  const body = new FormData();
  body.append("file", file);
  return request("/scans/file", { method: "POST", headers: scanHeaders(), body, timeoutMs: 60_000 });
};

export const getScanHistory = (limit = 50, scanner = "") =>
  request(`/scans?limit=${limit}${scanner ? `&scanner=${encodeURIComponent(scanner)}` : ""}`, {headers: scanHeaders()});

export const getScan = (id) => request(`/scans/${encodeURIComponent(id)}`, {headers: scanHeaders()});
export const deleteScan = (id) => request(`/scans/${encodeURIComponent(id)}`, { method: "DELETE", headers: scanHeaders() });
export const explainScan = (scanId, question = "Bu natijani tushuntiring.") =>
  request("/assistant/explain", { method: "POST", headers: scanHeaders(), body: JSON.stringify({ scan_id: scanId, question }) });
export const getHealth = () => request("/health");
export const getReadiness = () => request("/ready");

const authHeader = () => {
  if (typeof window === "undefined") return {};
  const token = localStorage.getItem("xq-access-token");
  return token ? { Authorization: `Bearer ${token}` } : {};
};
export const registerAccount = (email, password, display_name = "") => request("/auth/register", {method:"POST",body:JSON.stringify({email,password,display_name})});
export const loginAccount = (email, password) => request("/auth/login", {method:"POST",body:JSON.stringify({email,password})});
export const getMe = () => {
  if (typeof window !== "undefined" && !localStorage.getItem("xq-access-token")) {
    return Promise.reject(new ApiError("Hisobga kirish talab qilinadi.", {status: 401, code: "auth_required"}));
  }
  return request("/auth/me", {headers:authHeader()});
};
export const getTeams = () => request("/teams", {headers:authHeader()});
export const createTeam = (name) => request("/teams", {method:"POST",headers:authHeader(),body:JSON.stringify({name})});
export const getMonitoringTargets = (kind = "") => request(`/monitoring/targets${kind ? `?kind=${encodeURIComponent(kind)}` : ""}`, {headers:scanHeaders()});
export const addMonitoringTarget = (target, interval_minutes=60, kind="domain") => request("/monitoring/targets", {method:"POST",headers:scanHeaders(),body:JSON.stringify({target,interval_minutes,kind})});
export const checkMonitoringTarget = (id) => request(`/monitoring/targets/${encodeURIComponent(id)}/check`, {method:"POST",headers:scanHeaders()});
export const deleteMonitoringTarget = (id) => request(`/monitoring/targets/${encodeURIComponent(id)}`, {method:"DELETE",headers:scanHeaders()});
export const getThreatProviders = () => request("/threat-intel/providers");
export const lookupUrlThreat = (url) => request("/threat-intel/url", {method:"POST",body:JSON.stringify({url})});
export const lookupHashThreat = (sha256) => request("/threat-intel/hash", {method:"POST",body:JSON.stringify({sha256})});
export const getBillingPlans = () => request("/billing/plans");
export const deleteTeam = (id) => request(`/teams/${encodeURIComponent(id)}`, {method:"DELETE",headers:authHeader()});
export const getSetting = (key) => request(`/platform/settings/${encodeURIComponent(key)}`, {headers:authHeader()});
export const saveSetting = (key, enabled, value='') => request(`/platform/settings/${encodeURIComponent(key)}`, {method:'PUT',headers:authHeader(),body:JSON.stringify({enabled,value})});
export const getApiKeys = () => request('/platform/api-keys',{headers:authHeader()});
export const createApiKey = (name) => request('/platform/api-keys',{method:'POST',headers:authHeader(),body:JSON.stringify({name})});
export const deleteApiKey = (id) => request(`/platform/api-keys/${encodeURIComponent(id)}`,{method:'DELETE',headers:authHeader()});
export const getWebhooks = () => request('/platform/webhooks',{headers:authHeader()});
export const createWebhook = (url,event='scan.completed') => request('/platform/webhooks',{method:'POST',headers:authHeader(),body:JSON.stringify({url,event})});
export const deleteWebhook = (id) => request(`/platform/webhooks/${encodeURIComponent(id)}`,{method:'DELETE',headers:authHeader()});
export const getActivity = () => request('/platform/activity',{headers:authHeader()});
export const getTeamMembers = (teamId) => request(`/teams/${encodeURIComponent(teamId)}/members`,{headers:authHeader()});
export const addTeamMember = (teamId,email,role='member') => request(`/teams/${encodeURIComponent(teamId)}/members`,{method:'POST',headers:authHeader(),body:JSON.stringify({email,role})});
export const removeTeamMember = (teamId,id) => request(`/teams/${encodeURIComponent(teamId)}/members/${encodeURIComponent(id)}`,{method:'DELETE',headers:authHeader()});

export const lookupIpThreat = (ip) => request('/threat-intel/ip', {method:'POST',body:JSON.stringify({ip})});
const canonicalAssistantContext = (context='') => {
  let raw = context;
  if (!raw && typeof window !== 'undefined') raw = window.sessionStorage.getItem('xq-ai-context') || '';
  if (!raw) return '';
  try {
    const value = typeof raw === 'string' ? JSON.parse(raw) : raw;
    if (!value || typeof value !== 'object') return '';
    const canonical = {
      locale: value.locale,
      scanner: value.scanner || value.page,
      target: value.target,
      normalized_target: value.normalized_target || value.target,
      risk_score: value.risk_score ?? value.score,
      risk_level: value.risk_level || value.level,
      confidence: value.confidence,
      evidence: value.evidence || value.signals,
      recommendations: value.recommendations || (value.recommend ? [value.recommend] : undefined),
      limitations: value.limitations,
    };
    Object.keys(canonical).forEach(key => {
      if (canonical[key] === undefined || canonical[key] === null) delete canonical[key];
    });
    return JSON.stringify(canonical);
  } catch {
    return '';
  }
};
export const chatAssistant = (message, context='') => request('/assistant/chat',{method:'POST',headers:scanHeaders(),body:JSON.stringify({message,context:canonicalAssistantContext(context)})});
export const malwareDetect = (file) => { const body=new FormData(); body.append('file',file); return request('/malware/detect',{method:'POST',headers:authHeader(),body,timeoutMs:60000}); };
export const yaraScan = (file) => { const body=new FormData(); body.append('file',file); return request('/malware/yara',{method:'POST',headers:authHeader(),body,timeoutMs:60000}); };
export const sandboxScan = (file) => { const body=new FormData(); body.append('file',file); return request('/malware/sandbox',{method:'POST',headers:authHeader(),body,timeoutMs:60000}); };
export const getTeamAudit = (teamId) => request(`/teams/${encodeURIComponent(teamId)}/audit`,{headers:authHeader()});
export const getSessions = () => request('/auth/sessions',{headers:authHeader()});
export const revokeSession = (id) => request(`/auth/sessions/${encodeURIComponent(id)}`,{method:'DELETE',headers:authHeader()});
export const setup2FA = () => request('/auth/2fa/setup',{method:'POST',headers:authHeader()});
export const enable2FA = (code) => request('/auth/2fa/enable',{method:'POST',headers:authHeader(),body:JSON.stringify({code})});
export const disable2FA = (code) => request('/auth/2fa',{method:'DELETE',headers:authHeader(),body:JSON.stringify({code})});
export const getInvoices = () => request('/billing/invoices',{headers:authHeader()});
export const getBillingUsage = () => request('/billing/usage',{headers:authHeader()});
export const getSubscription = () => request('/billing/subscription',{headers:authHeader()});
export const createCheckout = (plan) => request('/billing/checkout',{method:'POST',headers:authHeader(),body:JSON.stringify({plan,success_url:window.location.origin,cancel_url:window.location.origin})});
export const getWebhookDeliveries = () => request('/platform/webhook-deliveries',{headers:authHeader()});
