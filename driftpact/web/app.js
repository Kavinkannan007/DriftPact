const element = (id) => document.getElementById(id);
const services = {loan: "Loan Processing", kyc: "KYC Verification", insurance: "Insurance Partner", analytics: "Analytics"};
const views = {overview: "Overview", remediation: "Remediation", audit: "Audit trail"};
const icons = {
  layers: '<path d="m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  arrows: '<path d="M20 7H4m0 0 4-4M4 7l4 4m-4 6h16m0 0-4-4m4 4-4 4"/>',
  shield: '<path d="M12 22s8-4 8-11V6l-8-3-8 3v5c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/>',
  activity: '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
  play: '<path d="M7 4v16l13-8L7 4Z"/>',
  network: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="2" y="16" width="6" height="5" rx="1"/><rect x="16" y="16" width="6" height="5" rx="1"/><path d="M12 8v4m-7 4v-4h14v4"/>',
  server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
  ban: '<circle cx="12" cy="12" r="8"/><path d="m6.3 6.3 11.4 11.4"/>',
  check: '<path d="m5 12 4 4 10-10"/>',
  download: '<path d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/>',
};
let snapshot;
let refreshPending;
const busy = new Set();

function icon(name) {
  return `<span data-icon="${name}" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${icons[name]}</svg></span>`;
}

function safe(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[character]));
}

function label(value) {
  return value.toLowerCase().replaceAll("_", " ").replace(/^./, (letter) => letter.toUpperCase());
}

function timestamp(value, options = {}) {
  return new Date(value).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short", ...options});
}

function time(value) {
  return `<time datetime="${safe(value)}">${safe(timestamp(value, {dateStyle: undefined}))}</time>`;
}

function date(value) {
  return `<time datetime="${safe(value)}">${safe(new Date(value).toLocaleDateString(undefined, {dateStyle: "medium"}))}</time>`;
}

function text(id, value) {
  element(id).textContent = value;
}

function content(id, html) {
  const target = element(id);
  if (target.dataset.rendered !== html) {
    target.innerHTML = html;
    target.dataset.rendered = html;
  }
}

function tag(value) {
  return `<span class="tag">${safe(value)}</span>`;
}

function pill(value, tone) {
  return `<span class="pill ${tone}">${safe(value)}</span>`;
}

function emptyRow(span, message) {
  return `<tr><td class="table-empty" colspan="${span}">${safe(message)}</td></tr>`;
}

function notice(message, error = false) {
  const target = element("notice");
  target.textContent = message;
  target.className = message ? `notice${error ? " error" : ""}` : "";
}

function connection(connected) {
  text("connection", connected ? "Proxy online" : "Proxy unavailable");
  text("sidebar-status", connected ? "Connected to local proxy" : "Disconnected from proxy");
  for (const id of ["topbar-dot", "sidebar-dot"]) {
    element(id).className = `connection-dot ${connected ? "online" : "offline"}`;
  }
}

function render(data) {
  const {alerts, flows, jobs, decisions, partners, events, audit, inspection, revocations} = data;
  const acknowledged = jobs.filter((job) => job.status === "ACKNOWLEDGED").length;
  const failed = jobs.filter((job) => job.status === "FAILED").length;
  const holds = decisions.filter((decision) => decision.action === "LEGAL_HOLD");
  for (const node of document.querySelectorAll("[data-customer]")) {
    node.textContent = data.customer_id;
  }
  text("metric-services", partners.length);
  text("metric-online", `${partners.filter((partner) => partner.online).length} services online`);
  text("metric-alerts", data.alert_count);
  text("metric-flows", flows.length);
  text("metric-jobs", jobs.length);
  text("metric-jobs-detail", `${acknowledged} acknowledged`);
  text("open-jobs", jobs.length - acknowledged - failed);
  text("ack-jobs", acknowledged);
  text("failed-jobs", failed);
  text("hold-count", holds.length);
  text("audit-count", audit.count);
  text("audit-head", audit.head);
  text("inspection-status", `Inspection queue: ${inspection.queued} pending, ${inspection.dropped} dropped, ${inspection.errors} errors`);
  element("demo-reset").hidden = data.demo_reset !== true;

  content("drift-list", alerts.map((alert) => `<div class="drift-entry">
    <div><strong>${safe(alert.category)} first seen in ${safe(services[alert.service])}</strong>
    <small>${safe(alert.endpoint)} · ${safe(label(alert.direction))}</small></div>
    ${time(alert.first_seen_at)}</div>`).join("") ||
    '<div class="empty"><strong>No drift detected</strong><span>Generate baseline traffic, then simulate drift to expose a new Analytics field.</span></div>');

  const lineage = new Map();
  for (const flow of flows) {
    const group = `${flow.service}:${flow.purpose}`;
    if (!lineage.has(group)) lineage.set(group, {...flow, categories: []});
    const row = lineage.get(group);
    row.categories.push(flow.category);
    if (row.last_seen_at < flow.last_seen_at) row.last_seen_at = flow.last_seen_at;
  }
  content("lineage-rows", [...lineage.values()].map((row) => `<tr>
    <td>${safe(services[row.service])}</td><td>${row.categories.map(tag).join("")}</td>
    <td>${safe(label(row.purpose))}</td><td>${time(row.last_seen_at)}</td></tr>`).join("") ||
    emptyRow(4, "No linked flows yet. Generate traffic to discover this customer's data."));

  content("partner-list", partners.map((partner) => {
    const isBusy = busy.has(`partner:${partner.service}`);
    return `<li><span class="partner-name">${icon("server")}${safe(services[partner.service])}</span>
      <div class="partner-tools">${pill(partner.online ? "Online" : "Offline", partner.online ? "good" : "warn")}
      <button type="button" class="button secondary compact" data-partner="${safe(partner.service)}"
        aria-label="${partner.online ? "Pause" : "Restore"} ${safe(services[partner.service])}" ${isBusy ? "disabled" : ""}>
        ${partner.online ? "Pause" : "Restore"}</button></div></li>`;
  }).join(""));
  const revoked = revocations.find((item) => item.purpose === element("purpose").value);
  text("consent-status", revoked ? `Revoked ${timestamp(revoked.revoked_at)}` : "");

  const tones = {FAILED: "bad", ACKNOWLEDGED: "good", RETRYING: "warn", RUNNING: "blue", PENDING: "blue"};
  const filter = element("job-filter").value;
  content("job-rows", jobs.filter((job) => !filter || job.status === filter).map((job) => {
    const retry = job.status === "FAILED"
      ? `<button type="button" class="button secondary compact" data-job="${safe(job.id)}" ${busy.has(`job:${job.id}`) ? "disabled" : ""}>Retry job</button>` : "";
    const details = job.status === "RETRYING"
      ? `<small>Next attempt ${safe(timestamp(job.next_attempt_at * 1000, {dateStyle: undefined, timeStyle: "medium"}))}</small>` : "";
    return `<tr><td>${safe(services[job.service])}</td><td>${tag(job.category)}</td><td>${safe(label(job.action))}</td>
      <td>${pill(label(job.status), tones[job.status])}</td><td>${safe(job.attempts)}</td>
      <td><div class="delivery">${job.last_error ? `<small>${safe(job.last_error)}</small>` : ""}${details}${retry || details || job.last_error ? retry : "—"}</div></td></tr>`;
  }).join("") || emptyRow(6, filter ? "No jobs match this status." : "No jobs yet. Generate traffic and revoke a purpose to queue remediation."));

  content("hold-rows", holds.map((row) => `<tr><td>${safe(services[row.service])}</td><td>${tag(row.category)}</td>
    <td>${safe(label(row.purpose))}</td><td><code>${safe(row.rule_id)}</code></td><td>${date(row.expires_at)}</td></tr>`).join("") ||
    emptyRow(5, "No data is on legal hold."));
  content("event-rows", events.map((event) => `<tr><td>${safe(event.seq)}</td><td>${safe(label(event.event))}</td>
    <td class="nowrap">${safe(timestamp(event.timestamp))}</td>
    <td><code title="${safe(event.hash)}">${safe(event.hash.slice(0, 18))}…</code></td></tr>`).join("") ||
    emptyRow(4, "No audit events yet."));
}

async function api(path, payload, headers = {}) {
  const options = payload === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json", ...headers},
    body: JSON.stringify(payload),
  };
  const response = await fetch(path, {...options, cache: "no-store", signal: AbortSignal.timeout(9000)});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function refresh() {
  if (!refreshPending) {
    refreshPending = api("/api/dashboard").then((data) => {
      snapshot = data;
      connection(true);
      render(data);
      return data;
    }).catch((error) => {
      connection(false);
      throw error;
    }).finally(() => { refreshPending = undefined; });
  }
  return refreshPending;
}

async function waitFor(predicate) {
  const deadline = Date.now() + 4500;
  do {
    const state = await refresh();
    if (predicate(state)) return true;
    await new Promise((resolve) => setTimeout(resolve, 150));
  } while (Date.now() < deadline);
  return false;
}

async function run(key, button, work) {
  if (busy.has(key)) return;
  busy.add(key);
  button.disabled = true;
  notice("");
  try {
    notice(await work());
  } catch (error) {
    notice(error.message || "The operation failed.", true);
  } finally {
    busy.delete(key);
    button.disabled = false;
    if (snapshot) render(snapshot);
    refresh().catch(() => {});
  }
}

function proxy(service, query = "") {
  return api(`/proxy/${service}/record${query}`);
}

const commands = {
  async traffic() {
    const targets = Object.keys(services);
    const replies = await Promise.allSettled(targets.map((service) => proxy(service)));
    const ready = targets.filter((_, index) => replies[index].status === "fulfilled");
    if (!ready.length) throw new Error("No partner responded. Check partner status and try again.");
    await waitFor((state) => ready.every((service) => state.flows.some((flow) => flow.service === service)));
    return `Generated traffic through ${ready.length} of ${targets.length} partner services.`;
  },
  async leak() {
    const state = await refresh();
    if (!state.flows.some((flow) => flow.service === "analytics" && flow.category === "EMAIL")) {
      await proxy("analytics");
      const baseline = await waitFor((next) => next.flows.some((flow) => flow.service === "analytics" && flow.category === "EMAIL"));
      if (!baseline) throw new Error("Analytics baseline is unavailable. Review inspection status and partner state.");
    }
    const result = await proxy("analytics", "?leak=1");
    if (!result.records?.some((record) => record.pan)) {
      return "Analytics already removed the fixture PAN. Run with a fresh state directory to repeat first-seen drift.";
    }
    const found = await waitFor((next) => next.alerts.some((alert) =>
      alert.service === "analytics" && alert.direction === "response" && alert.category === "PAN"));
    return found ? "Analytics PAN drift is visible in the alert feed." : "The Analytics response passed through the proxy. Review inspection status if the alert is delayed.";
  },
  async verify() {
    return verification(await api("/api/audit/verify"));
  },
  async reset() {
    if (!window.confirm("Reset the synthetic traffic, decisions, and audit events in your demo workspace?")) return "";
    await api("/api/demo/reset", {confirm: "reset synthetic demo"});
    return "The synthetic demo is ready to run again.";
  },
};

function verification(result) {
  if (!result.valid) {
    throw new Error(`Audit verification failed${result.seq ? ` at entry ${result.seq}` : ""}. ${result.error}.`);
  }
  return `Verified ${result.count} audit ${result.count === 1 ? "entry" : "entries"}.`;
}

function navigate() {
  const name = location.hash.slice(1);
  const current = Object.hasOwn(views, name) ? name : "overview";
  if (element("breadcrumb").textContent !== views[current]) notice("");
  for (const view of Object.keys(views)) {
    element(view).hidden = view !== current;
    const nav = document.querySelector(`[data-view="${view}"]`);
    if (view === current) nav.setAttribute("aria-current", "page");
    else nav.removeAttribute("aria-current");
  }
  text("breadcrumb", views[current]);
  document.title = `${views[current]} · DriftPact`;
}

for (const node of document.querySelectorAll("[data-icon]")) {
  node.innerHTML = new DOMParser().parseFromString(icon(node.dataset.icon), "text/html").body.firstChild.innerHTML;
}

document.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  const {command, partner, job} = button.dataset;
  if (command && Object.hasOwn(commands, command)) run(command, button, commands[command]);
  if (partner && snapshot) run(`partner:${partner}`, button, async () => {
    const online = !snapshot.partners.find((entry) => entry.service === partner).online;
    await api(`/api/partners/${partner}`, {online});
    return `${services[partner]} is ${online ? "back online" : "paused"}.`;
  });
  if (job) run(`job:${job}`, button, async () => {
    await api(`/api/jobs/${job}/retry`, {});
    return "The failed job was requeued with its original idempotency key.";
  });
});

element("consent-form").addEventListener("submit", (event) => {
  event.preventDefault();
  run("revoke", element("revoke"), async () => {
    const state = await refresh();
    const purpose = element("purpose").value;
    const result = await api("/api/consents/revoke", {customer_id: state.customer_id, purpose});
    const holds = result.decisions.filter((decision) => decision.action === "LEGAL_HOLD").length;
    return `Revoked ${label(purpose).toLowerCase()}. ${result.decisions.length - holds} remediation decisions and ${holds} legal holds. New matching lineage will be evaluated automatically.`;
  });
});

element("audit-form").addEventListener("submit", (event) => {
  event.preventDefault();
  run("verify-file", element("verify-file"), async () => {
    const file = element("audit-file").files[0];
    if (!file || file.size > 8 * 1024 * 1024) throw new Error("Choose an audit JSON file of up to 8 MiB.");
    const checkpoint = element("audit-checkpoint").value;
    const headers = checkpoint ? {"X-DriftPact-Expected-Head": checkpoint} : {};
    return verification(await api("/api/audit/verify", JSON.parse(await file.text()), headers));
  });
});

for (const id of ["job-filter", "purpose"]) {
  element(id).addEventListener("change", () => { if (snapshot) render(snapshot); });
}

document.querySelector(".skip").addEventListener("click", (event) => {
  event.preventDefault();
  element("main").focus();
});
window.addEventListener("hashchange", navigate);
navigate();
refresh().catch(() => notice("Cannot reach the local DriftPact proxy.", true));
window.setInterval(() => { if (!document.hidden) refresh().catch(() => {}); }, 1250);
