"use strict";
const $ = (selector) => document.querySelector(selector);
const tabs = [
  ["Overview", "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"],
  ["Alerts", "M12 3 2 21h20L12 3zM12 10v4m0 3v.3"],
  ["Endpoints", "M2 4h20v13H2zM8 21h8m-4 0v-4"],
  ["Investigations", "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM16 16l5 5M7 11h2l1-3 2 5 1-2h2"],
  ["AI governance", "m10 4 2.5 6.5L19 13l-6.5 2.5L10 22l-2.5-6.5L1 13l6.5-2.5ZM19 2v6m-3-3h6"],
  ["Policies", "M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM8 12l3 3 5-6"],
  ["Operators", "M14 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM2 21a8 6 0 0 1 16 0M18 5q6 3 0 6m1 5q3 1 3 5"],
  ["Audit log", "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2"],
  ["Exports", "M12 2v14m-5-5 5 5 5-5M3 16v5h18v-5"],
  ["Rollouts", "M12 2 2 7l10 5 10-5ZM2 12l10 5 10-5M2 17l10 5 10-5"],
];
const paths = {
  ...Object.fromEntries(tabs),
  building: "M4 21V3h11v18M2 21h20M15 9h5v12M8 7h3M8 11h3M8 15h3",
  refresh: "M20 10a8 8 0 1 0-1 7M20 4v6h-6",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0ZM15 15l6 6",
  priority: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM12 7v5m0 3v.3",
  arrow: "M6 18 18 6M7 6h11v11",
};
function icon(key) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("viewBox", "0 0 24 24");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", paths[key]);
  svg.append(path);
  return svg;
}
for (const slot of document.querySelectorAll("[data-icon]")) slot.append(icon(slot.dataset.icon));
let view = "Overview",
  page = 0,
  request = 0,
  data,
  timer,
  expiry;
const date = (seconds, missing = "No receipt") =>
  seconds == null ? missing : new Date(seconds * 1000).toLocaleString();
const utc = new Intl.DateTimeFormat(undefined, {
  timeZone: "UTC",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const healthStates = ["Recent", "Recent with failures", "Stale", "No sample", "Clock ahead", "Retired"];
const el = (tag, value, cls) => {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (cls) node.className = cls;
  return node;
};
function button(label, action, cls) {
  const b = el("button", label, cls);
  b.type = "button";
  b.onclick = async () => {
    try {
      await action();
    } catch (error) {
      showError(error);
    }
  };
  return b;
}
function showError(error) {
  $("#error").textContent = error.message;
}
function reset() {
  ++request;
  clearTimeout(expiry);
  $("dialog").close();
  $("article").replaceChildren();
  $("#shell").hidden = true;
  $("#login").hidden = false;
  $("#search").value = "";
  $("#table").replaceChildren();
  $("#extra").replaceChildren();
  data = null;
  windowHours = 24;
  view = "Overview";
  page = 0;
}
async function api(route, body) {
  const options = body
    ? {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Watchpost": "1" },
        body: JSON.stringify(body),
      }
    : {};
  const response = await fetch("/api/" + route, options);
  if (response.status === 401 || (response.status === 403 && data?.role === "support")) reset();
  if (!response.ok)
    throw Error(
      {
        401: "Sign in again with your operator passphrase.",
        403: "Access denied.",
        400: "Request rejected. Refresh to check for changes.",
        429: "Too many attempts. Retry in a minute.",
      }[response.status] || "Service unavailable. Check the server and storage.",
    );
  return response.json();
}
function table(headers, rows, host = $("#table")) {
  host.replaceChildren();
  if (!rows.length) {
    host.append(
      el("p", $("#search").value ? "No matching records." : "No records in this view.", "empty"),
    );
    return;
  }
  const grid = el("table");
  const header = grid.createTHead().insertRow();
  headers.forEach((title) => {
    const cell = el("th", title);
    cell.scope = "col";
    header.append(cell);
  });
  const body = grid.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values)
      row.insertCell().append(value instanceof Node ? value : String(value ?? "—"));
  }
  host.append(grid);
}
const pill = (value) => el("span", value, "pill " + value);
function hourlyCounts() {
  const first = Math.floor(data.now / 3600) - 23;
  const counts = new Map(data.trend.map((row) => [row.hour, row]));
  return Array.from(
    { length: 24 },
    (_, i) => counts.get(first + i) || { hour: first + i, events: 0, alerts: 0 },
  );
}
let windowHours = 24;
const colors = ["#36d9bb", "#fb7487", "#ffb85f", "#8397b4", "#79b7ff", "#b6a0fa"];
function graph() {
  $("#tip").hidden = true;
  if (!data || $("#overview-panels").hidden) return;
  const canvas = $("#chart canvas"),
    w = canvas.clientWidth,
    h = canvas.clientHeight;
  if (w < 100 || !h) return;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = w * ratio;
  canvas.height = h * ratio;
  const c = canvas.getContext("2d");
  c.scale(ratio, ratio);
  const values = hourlyCounts().slice(-windowHours);
  const peak = Math.max(1, ...values.map((v) => v.events));
  const steps = Math.min(4, peak);
  const max = Math.ceil(peak / steps) * steps;
  c.font = "11px system-ui";
  const left = c.measureText(String(max)).width + 13,
    right = w - 20,
    base = h - 28;
  const dx = (right - left) / (values.length - 1);
  const x = (i) => left + i * dx,
    y = (n) => base - ((base - 10) * n) / max;
  c.fillStyle = "#9caec5";
  c.strokeStyle = "#293b52";
  c.setLineDash([3, 4]);
  c.textAlign = "right";
  for (let i = 0; i <= steps; i++) {
    const value = (max * i) / steps,
      py = y(value);
    c.fillText(String(value), left - 10, py + 4);
    c.beginPath();
    c.moveTo(left, py);
    c.lineTo(right, py);
    c.stroke();
  }
  c.textAlign = "center";
  const step = Math.ceil(55 / dx);
  values.forEach((v, i) => {
    if (i % step === 0) c.fillText(String(v.hour % 24).padStart(2, "0") + ":00", x(i), h - 6);
  });
  c.setLineDash([]);
  function series(key, color) {
    c.beginPath();
    values.forEach((v, i) => c.lineTo(x(i), y(v[key])));
    c.lineWidth = 2.3;
    c.lineJoin = "round";
    c.strokeStyle = color;
    c.stroke();
    if (key === "events") {
      c.lineTo(right, base);
      c.lineTo(left, base);
      const fade = c.createLinearGradient(0, 0, 0, base);
      fade.addColorStop(0, color + "60");
      fade.addColorStop(1, color + "05");
      c.fillStyle = fade;
      c.fill();
    }
    c.fillStyle = color;
    values.forEach((v, i) => {
      if (!v[key]) return;
      c.beginPath();
      c.arc(x(i), y(v[key]), key === "events" ? 4 : 2.7, 0, 2 * Math.PI);
      c.fill();
    });
  }
  series("events", colors[0]);
  c.setLineDash([5, 4]);
  series("alerts", colors[2]);
  const tip = $("#tip");
  canvas.onpointermove = (event) => {
    const i = Math.min(values.length - 1, Math.max(0, Math.round((event.offsetX - left) / dx)));
    const v = values[i];
    tip.textContent =
      utc.format(v.hour * 3600000) +
      " UTC\n" +
      v.events.toLocaleString() +
      " total · " +
      v.alerts.toLocaleString() +
      " flagged";
    tip.hidden = false;
    tip.style.left = Math.max(0, Math.min(w - tip.offsetWidth, x(i) - tip.offsetWidth / 2)) + "px";
  };
  canvas.onpointerleave = () => (tip.hidden = true);
}
function activity() {
  const hours = hourlyCounts().slice(-windowHours);
  const records = hours.reduce((sum, row) => sum + row.events, 0);
  const flagged = hours.reduce((sum, row) => sum + row.alerts, 0);
  $("#chart-totals").textContent =
    records.toLocaleString() + " records · " + flagged.toLocaleString() + " flagged";
  for (const b of document.querySelectorAll("#ranges button"))
    b.setAttribute("aria-pressed", String(Number(b.value) === windowHours));
  table(
    ["UTC hour", "Other records", "Flagged", "Total"],
    hours
      .reverse()
      .map((hour) => [
        utc.format(hour.hour * 3600000),
        hour.events - hour.alerts,
        hour.alerts,
        hour.events,
      ]),
    $("#hourly-table"),
  );
  graph();
}
for (const b of document.querySelectorAll("#ranges button"))
  b.onclick = () => {
    windowHours = Number(b.value);
    activity();
  };
function overviewPanels() {
  const { active, high, investigating, governance } = data.summary;
  const counts = new Map(healthStates.map((state) => [state, 0]));
  for (const endpoint of data.endpoints)
    counts.set(endpoint.health_status, counts.get(endpoint.health_status) + 1);
  const total = data.endpoints.length;
  const recent = counts.get("Recent") + counts.get("Recent with failures");
  const cards = [
    ["Active alerts", active, investigating + " investigating", "Alerts"],
    ["High priority", high, "Of active alerts", "Alerts", "priority"],
    ["Tracked endpoints", total, recent + " with recent samples", "Endpoints"],
    ["AI governance", governance, "Retained records", "AI governance"],
  ];
  for (const [name, count, detail, destination, symbol] of cards) {
    const card = button(undefined, () => navigate(destination), "metric");
    const title = el("span", name, "metric-name");
    title.prepend(icon(symbol || destination));
    title.append(icon("arrow"));
    card.append(title, el("b", count.toLocaleString()), el("span", detail, "metric-detail"));
    $("#metrics").append(card);
  }
  activity();
  let offset = 0;
  const arcs = [];
  $("#endpoint-total").textContent = total.toLocaleString();
  $(".ring span").textContent = total === 1 ? "Endpoint" : "Endpoints";
  $("#health-counts").replaceChildren(
    ...healthStates.map((state, i) => {
      const count = counts.get(state);
      const row = el("div");
      const label = el("dt", state);
      label.style.setProperty("--dot", colors[i]);
      row.append(label, el("dd", count.toLocaleString()));
      if (count) {
        const end = offset + (count / total) * 360;
        arcs.push(colors[i] + " " + offset + "deg " + end + "deg");
        offset = end;
      }
      return row;
    }),
  );
  $("#donut").style.background = total ? "conic-gradient(" + arcs.join(",") + ")" : "";
}
function healthPill(status) {
  const tone = {
    Recent: "Healthy",
    "Recent with failures": "Failed",
    Stale: "Pending",
    "Clock ahead": "Pending",
  };
  return el("span", status, "pill " + (tone[status] || ""));
}
function choose(values, selected, action) {
  const menu = el("select");
  menu.setAttribute("aria-label", "Change status or role");
  values.forEach((v) => menu.add(new Option(v, v, false, v === selected)));
  menu.onchange = async () => {
    menu.disabled = true;
    try {
      await action(menu.value);
      await load();
    } catch (error) {
      menu.value = selected;
      showError(error);
    } finally {
      menu.disabled = false;
    }
  };
  return menu;
}
async function openEvidence(item) {
  const snapshot = data;
  const selectedView = view;
  const result = await api("record?id=" + encodeURIComponent(item.id));
  const body = $("article"),
    doc = result.evidence;
  if (view !== selectedView || data?.actor !== snapshot.actor || data?.tenant !== snapshot.tenant)
    return;
  const fields = el("dl", undefined, "evidence-fields");
  for (const [label, value] of [
    ["Record type", item.kind],
    ["Priority", item.priority || "Unflagged"],
    ["Status", item.status],
    ["Console receipt", date(item.created)],
    ["Endpoint ID", item.endpoint],
    ["Record ID", item.id],
    ["Evidence SHA-256", result.sha256],
  ])
    fields.append(el("dt", label), el("dd", value));
  body.replaceChildren(el("h2", item.title), fields);
  if (item.kind === "Investigation") {
    body.append(el("p", "Capture continuity · " + doc.capture_continuity));
    const ancestry = el("details");
    ancestry.append(
      el("summary", "Observed process ancestry"),
      el("pre", JSON.stringify(doc.trigger_ancestry, null, 2)),
    );
    body.append(ancestry, el("h3", "Event timeline"));
    for (const row of doc.timeline) {
      const detail = el("details");
      detail.append(
        el("summary", row.observed_at + " · " + row.type + " · PID " + row.pid),
        el("p", row.included_as + " · " + row.outcome),
        el("pre", row.original_json_line),
      );
      body.append(detail);
    }
  } else body.append(el("pre", JSON.stringify(doc, null, 2)));
  if (data) $("dialog").showModal();
}
function records() {
  const names = new Map(data.endpoints.map((e) => [e.id, e.name]));
  table(
    ["Activity", "Endpoint", "Priority", "Status", "Owner", "Received"],
    data.items.map((item) => {
      const title =
        data.role === "viewer" ? item.title : button(item.title, () => openEvidence(item), "link");
      const status =
        data.role === "viewer" || !item.priority
          ? pill(item.status)
          : choose(["Open", "Investigating", "Resolved"], item.status, (status) =>
              api("triage", { id: item.id, revision: item.revision, status }),
            );
      const activity = el("div", undefined, "record");
      const glyph = el("span", undefined, item.priority ? "risk" : "");
      glyph.append(
        icon(
          item.priority ? "Alerts" : item.kind === "AI governance" ? "AI governance" : "Investigations",
        ),
      );
      activity.append(glyph, title);
      return [
        activity,
        names.get(item.endpoint) || item.endpoint,
        item.priority ? pill(item.priority) : "—",
        status,
        item.owner || "—",
        date(item.created),
      ];
    }),
  );
}
async function change(route, body) {
  await api(route, body);
  await load();
}
function policies(items) {
  table(
    ["Policy", "Scope", "Author", "Review", "Decision", "Delivery"],
    items.map((p) => {
      const decisions = el("div");
      if (p.status === "Pending" && data.role === "admin" && p.author !== data.actor) {
        for (const decision of ["Approved", "Rejected"])
          decisions.append(
            button(decision === "Approved" ? "Approve" : "Reject", () =>
              change("review", { id: p.id, decision }),
            ),
          );
      } else decisions.textContent = p.reviewer || "—";
      const delivery = p.revision
        ? "Revision " +
          p.revision +
          " · " +
          (p.expires <= data.now ? "Expired" : p.staged ? "Staged " + date(p.staged) : "Awaiting pickup")
        : "—";
      return [p.title, p.scope, p.author, pill(p.status), decisions, delivery];
    }),
  );
  if (data.role === "viewer") return;
  const form = el("form");
  const title = el("input"),
    scope = el("textarea");
  title.placeholder = "Policy name";
  scope.placeholder = "Proposed scope and reason";
  title.required = scope.required = true;
  title.maxLength = 100;
  scope.maxLength = 500;
  form.append(
    el("h2", "Propose policy"),
    el("p", "Approval records a decision. Endpoint deployment requires a separate signed release."),
    title,
    scope,
    el("button", "Submit for review", "primary"),
  );
  form.onsubmit = (e) => {
    e.preventDefault();
    change("propose", { title: title.value, scope: scope.value }).catch(showError);
  };
  $("#extra").className = "panel";
  $("#extra").append(form);
}
function renderRollout(campaign) {
  if (!campaign.plan) {
    $("#table").replaceChildren(el("p", "No rollout scheduled for this tenant.", "empty"));
    return;
  }
  const names = new Map(data.endpoints.map((e) => [e.id, e.name]));
  table(
    ["Endpoint", "Group", "Reported state"],
    campaign.targets.map((t) => [
      names.get(t.endpoint) || t.endpoint,
      t.wave ? "Wave " + t.wave : "Canary",
      pill(t.state),
    ]),
  );
  const form = el("form");
  const healthy = campaign.targets.filter((t) => t.state === "Healthy").length;
  form.append(
    el("h2", campaign.release + " · " + campaign.status),
    el(
      "p",
      campaign.operation +
        " · sequence " +
        campaign.sequence +
        " · " +
        healthy +
        " of " +
        campaign.targets.length +
        " passed the health check · expires " +
        date(campaign.expires),
    ),
    el("p", "Plan SHA-256 · " + campaign.plan),
    el(
      "p",
      "Verified means the relay checked the installed files. A new collector session reports health separately.",
    ),
  );
  if (["Running", "Paused"].includes(campaign.status)) {
    const reason = el("input");
    reason.placeholder = "Ticket or reason for change";
    reason.maxLength = 160;
    form.onsubmit = (e) => e.preventDefault();
    for (const action of [campaign.status === "Paused" ? "resume" : "pause", "cancel"]) {
      const b = button(action[0].toUpperCase() + action.slice(1) + " rollout", () => {
        if (!reason.value.trim()) return showError(Error("Enter a ticket or reason."));
        if (
          action === "cancel" &&
          !window.confirm("Cancel future pickup? Already issued work may finish.")
        )
          return;
        return change("rollout", {
          plan: campaign.plan,
          wave: campaign.wave,
          revision: campaign.revision,
          reason: reason.value,
          action,
        });
      });
      b.type = "button";
      form.append(b);
    }
    form.insertBefore(reason, form.querySelector("button"));
  }
  $("#extra").className = "panel";
  $("#extra").append(form);
}
function supportControl(operator) {
  const control = el("div");
  const active = operator.expires > data.now;
  control.append(el("p", active ? "Health access until " + date(operator.expires) : "No health access"));
  const reason = el("input");
  reason.placeholder = "Support ticket or reason";
  reason.maxLength = 250;
  control.append(
    reason,
    button(active ? "End access" : "Grant 30 minutes", () =>
      change("support", { name: operator.name, reason: reason.value, minutes: active ? 0 : 30 }),
    ),
  );
  return control;
}
function navigate(tab) {
  view = tab;
  page = 0;
  $("#search").value = "";
  load().catch(showError);
}
async function load() {
  const ticket = ++request;
  const kind = view === "Investigations" ? "Investigation" : view;
  const special = ["Policies", "Operators", "Audit log", "Exports", "Endpoints", "Rollouts"].includes(
    view,
  );
  const params = new URLSearchParams({ page, kind: special ? "Overview" : kind, q: $("#search").value });
  const snapshot = await api("dashboard?" + params);
  if (ticket !== request) return;
  const route = {
    Rollouts: "rollout",
    Policies: "policies",
    Operators: "users",
    "Audit log": "audit?page=" + page,
  }[view];
  const more = route ? await api(route) : [];
  if (ticket !== request) return;
  data = snapshot;
  if (data.role === "support") view = "Endpoints";
  clearTimeout(expiry);
  expiry = setTimeout(reset, Math.max(0, data.expires - data.now) * 1000);
  $("#signin [role=alert]").textContent = "";
  $("#error").textContent = "";
  $("#login").hidden = true;
  $("#shell").hidden = false;
  $("#actor").textContent = data.actor;
  $("#role").textContent = data.role;
  $("#tenant").textContent = data.tenant;
  $("#avatar").textContent = Array.from(data.actor)[0]?.toUpperCase() || "";
  $("#date").textContent = new Date(data.now * 1000).toLocaleDateString(undefined, {
    weekday: "long",
    month: "long",
    day: "numeric",
    year: "numeric",
  });
  $("#title").textContent = view;
  $("#time").textContent = "Updated " + new Date(data.now * 1000).toLocaleTimeString();
  $("nav").replaceChildren(
    ...(data.role === "support"
      ? [tabs[2]]
      : tabs.slice(0, data.role === "admin" ? tabs.length : 6)
    ).map(([tab]) => {
      const b = button(tab, () => navigate(tab), view === tab ? "active" : "");
      b.prepend(icon(tab));
      if (tab === "Alerts" && data.summary.active)
        b.append(el("span", data.summary.active.toLocaleString(), "active-count"));
      if (view === tab) b.setAttribute("aria-current", "page");
      return b;
    }),
  );
  if (data.live_endpoint) {
    const live = button("Live logs", () => location.assign("/activity"));
    live.prepend(icon("Endpoints"));
    $("nav").children[2].after(live);
  }
  const overview = view === "Overview";
  $("#metrics").replaceChildren();
  $("#overview-panels").hidden = !overview;
  if (overview) overviewPanels();
  $("#extra").className = "";
  $("#extra").replaceChildren();
  $("#label").textContent = overview
    ? "Recent activity"
    : view === "Rollouts"
      ? "Linux release progress"
      : view === "Endpoints"
        ? "Endpoint inventory"
        : view === "Policies"
          ? "Policy review"
          : view === "Exports"
            ? "Integration exports"
            : view === "Operators"
              ? "Certificate bindings"
              : view === "Audit log"
                ? "Operator and relay actions"
                : data.total + " records";
  $("#query").hidden = special || data.role === "support";
  $("#pager").hidden =
    view === "Audit log" ? page === 0 && more.length < 50 : special || data.total <= 30;
  $("#prev").disabled = !page;
  $("#next").disabled = view === "Audit log" ? more.length < 50 : (page + 1) * 30 >= data.total;
  const from = page * 30 + 1;
  $("#page").textContent =
    view === "Audit log"
      ? "Page " + (page + 1)
      : from + "–" + Math.min(from + 29, data.total) + " of " + data.total.toLocaleString();
  if (view === "Endpoints")
    table(
      [
        "Name",
        "Endpoint ID",
        "Last relay receipt",
        "Collector sample",
        "Written in session",
        "Failures in session",
        "Sample status",
      ],
      data.endpoints.map((e) => [
        e.name,
        e.id,
        date(e.last_seen),
        date(e.sampled, "No sample"),
        e.written == null ? "—" : e.written.toLocaleString(),
        e.failures == null ? "—" : e.failures.toLocaleString(),
        healthPill(e.health_status),
      ]),
    );
  else if (view === "Operators")
    table(
      ["Identity", "Access"],
      more.map((u) => [
        u.name,
        u.enabled < 0
          ? "Revoked"
          : u.role === "support"
            ? supportControl(u)
            : ["admin", "relay", "archive"].includes(u.role)
              ? u.role
              : choose(["viewer", "analyst", "disabled"], u.enabled ? u.role : "disabled", (role) =>
                  api("access", { name: u.name, role }),
                ),
      ]),
    );
  else if (view === "Rollouts") renderRollout(more);
  else if (view === "Policies") policies(more);
  else if (view === "Audit log")
    table(
      ["Time", "Identity", "Action", "Subject"],
      more.map((e) => [date(e.at), e.actor, e.action, e.subject]),
    );
  else if (view === "Exports") {
    $("#table").replaceChildren(
      button(
        "Download event metadata · JSON",
        async () => {
          const items = [];
          for (let p = 0; p < 20; p++) {
            const batch = await api("export?page=" + p);
            items.push(...batch);
            if (batch.length < 1000) break;
          }
          const a = el("a");
          a.href = URL.createObjectURL(new Blob([JSON.stringify(items)], { type: "application/json" }));
          a.download = "watchpost-metadata.json";
          a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        },
        "primary",
      ),
    );
  } else records();
}
$("#signin").onsubmit = async (e) => {
  e.preventDefault();
  const field = $("#signin input"),
    value = field.value;
  field.value = "";
  try {
    await api("login", { password: value });
    await load();
  } catch (error) {
    $("#signin [role=alert]").textContent = error.message;
  }
};
$("#close").onclick = () => $("dialog").close();
$("#refresh").onclick = () => load().catch(showError);
$("#logout").onclick = async () => {
  try {
    await api("logout", {});
  } finally {
    reset();
  }
};
$("#search").oninput = () => {
  clearTimeout(timer);
  page = 0;
  timer = setTimeout(() => load().catch(showError), 220);
};
$("#prev").onclick = () => {
  page--;
  load().catch(showError);
};
$("#next").onclick = () => {
  page++;
  load().catch(showError);
};
window.addEventListener("resize", graph);
setInterval(() => {
  if (
    data &&
    ["Overview", "Endpoints", "Alerts", "AI governance"].includes(view) &&
    !$("dialog").open &&
    !document.activeElement.matches("input,select,textarea")
  )
    load().catch(showError);
}, 30000);
async function start() {
  const auth = await api("auth");
  if (auth.federated) {
    $("#signin label").hidden = true;
    $("#signin input").disabled = true;
    $("#signin p").textContent = "Continue with your organization’s identity provider.";
    $("#signin button").textContent = "Sign in with SSO";
    $("#signin").onsubmit = async (e) => {
      e.preventDefault();
      try {
        location.assign((await api("sso", {})).url);
      } catch (error) {
        $("#signin [role=alert]").textContent = error.message;
      }
    };
  }
  await load();
}
start().catch((error) => {
  if (!error.message.startsWith("Sign in again")) $("#signin [role=alert]").textContent = error.message;
});
