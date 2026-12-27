"use strict";
const $ = (selector) => document.querySelector(selector);
const tabs = [
  ["Overview", "◫"],
  ["Alerts", "△"],
  ["Endpoints", "▣"],
  ["Investigations", "◎"],
  ["AI governance", "◇"],
  ["Policies", "≡"],
  ["Operators", "♙"],
  ["Audit log", "◷"],
  ["Exports", "↓"],
  ["Rollouts", "↗"],
];
let view = "Overview",
  page = 0,
  request = 0,
  data,
  timer,
  expiry;
const date = (seconds) => (seconds ? new Date(seconds * 1000).toLocaleString() : "No receipt");
const el = (tag, value, cls) => {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (cls) node.className = cls;
  return node;
};
function button(label, action, cls) {
  const b = el("button", label, cls);
  b.onclick = () => Promise.resolve(action()).catch(showError);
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
function table(headers, rows) {
  const host = $("#table");
  host.replaceChildren();
  if (!rows.length) {
    host.append(
      el("p", $("#search").value ? "No matching records." : "No records in this view.", "empty"),
    );
    return;
  }
  const grid = el("table");
  const header = grid.createTHead().insertRow();
  headers.forEach((title) => header.append(el("th", title)));
  const body = grid.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values)
      row.insertCell().append(value instanceof Node ? value : String(value ?? "—"));
  }
  host.append(grid);
}
const pill = (value) => el("span", value, "pill " + value);
function graph() {
  if (!data || $("#chart").hidden) return;
  const canvas = $("canvas"),
    w = canvas.clientWidth,
    h = canvas.clientHeight;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = w * ratio;
  canvas.height = h * ratio;
  const c = canvas.getContext("2d");
  c.scale(ratio, ratio);
  const first = Math.floor(data.now / 3600) - 23;
  const values = Array.from(
    { length: 24 },
    (_, i) => data.trend.find((v) => v.hour === first + i) || { events: 0, alerts: 0 },
  );
  const max = Math.ceil(Math.max(1, ...values.map((v) => v.events)) / 4) * 4;
  const dx = (w - 75) / 24;
  c.font = "11px system-ui";
  c.fillStyle = "#617184";
  for (let i = 0; i <= 4; i++) {
    const y = 12 + i * 37;
    c.fillText(String((max * (4 - i)) / 4), 12, y + 4);
    c.fillStyle = "#edf1f4";
    c.fillRect(47, y, w - 66, 1);
    c.fillStyle = "#617184";
  }
  values.forEach((v, i) => {
    const x = 49 + i * dx;
    for (const [field, color] of [
      ["events", "#079889"],
      ["alerts", "#e58b44"],
    ]) {
      const size = (v[field] * 148) / max;
      c.fillStyle = color;
      c.fillRect(x, 160 - size, dx * 0.72, size);
    }
    if (i % (w < 520 ? 6 : 3) === 0) {
      c.fillStyle = "#617184";
      c.fillText(String((first + i) % 24).padStart(2, "0") + ":00", x, 182);
    }
  });
  c.fillStyle = "#617184";
  c.fillText("UTC", w - 38, 182);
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
  const result = await api("record?id=" + encodeURIComponent(item.id));
  const body = $("article"),
    doc = result.evidence;
  body.replaceChildren(el("h2", item.title), el("p", "SHA-256 · " + result.sha256));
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
      return [
        title,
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
  $("#tenant").textContent = "Tenant · " + data.tenant;
  $("#title").textContent = view;
  $("#time").textContent = "Updated " + new Date(data.now * 1000).toLocaleTimeString();
  $("nav").replaceChildren(
    ...(data.role === "support"
      ? [tabs[2]]
      : tabs.slice(0, data.role === "admin" ? tabs.length : 6)
    ).map(([tab, icon]) => {
      const b = button(tab, () => navigate(tab), view === tab ? "active" : "");
      b.prepend(el("b", icon));
      return b;
    }),
  );
  const overview = view === "Overview";
  $("#metrics").replaceChildren();
  if (overview) {
    for (const [name, count] of [
      ["Open alerts", data.summary.active],
      ["High priority", data.summary.high],
      ["Endpoints", data.endpoints.length],
      ["AI observations", data.summary.governance],
    ]) {
      const box = el("div", name, "metric");
      box.append(el("b", count.toLocaleString()));
      $("#metrics").append(box);
    }
  }
  $("#chart").hidden = !overview;
  graph();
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
  $("#search").hidden = special || data.role === "support";
  $("#pager").hidden =
    view === "Audit log" ? page === 0 && more.length < 50 : special || data.total <= 30;
  $("#prev").disabled = !page;
  $("#next").disabled = view === "Audit log" ? more.length < 50 : (page + 1) * 30 >= data.total;
  $("#page").textContent = "Page " + (page + 1);
  if (view === "Endpoints")
    table(
      [
        "Name",
        "Endpoint ID",
        "Last relay receipt",
        "Collector sample",
        "Written",
        "Failure counters",
        "Sample age",
      ],
      data.endpoints.map((e) => [
        e.name,
        e.id,
        date(e.last_seen),
        date(e.sampled),
        e.written,
        e.failures,
        pill(
          e.retired
            ? "Retired"
            : !e.sampled
              ? "Unknown"
              : data.now - e.sampled > 90
                ? "Stale"
                : "Recent",
        ),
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
