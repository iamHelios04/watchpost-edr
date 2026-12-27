"use strict";
const $ = (id) => document.getElementById(id);
let data,
  selected,
  filter = "all",
  rendered;
let historical,
  paging = [],
  revision = 0;
async function loadHistory(before, nextPages) {
  const token = ++revision;
  $("older").disabled = $("newer").disabled = true;
  $("range").textContent = "Loading…";
  try {
    const url = (inConsole ? "/api/live-history" : "/history") + "?before=" + (before ?? "");
    const response = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(5000) });
    if (token !== revision) return;
    if (inConsole && [401, 403].includes(response.status)) {
      document.body.replaceChildren();
      location.replace("/");
      return;
    }
    if (!response.ok) throw Error();
    const result = await response.json();
    if (token !== revision) return;
    historical = result;
    paging = nextPages;
    $("range").textContent =
      "Page " + (paging.length + 1) + " · " + data.retained.toLocaleString() + " stored";
    reset();
  } catch {
    if (token === revision) $("range").textContent = "History unavailable. Select History to retry.";
  } finally {
    if (token === revision) {
      $("older").disabled = !historical?.older;
      $("newer").disabled = !paging.length;
    }
  }
}
$("older").onclick = () => loadHistory(historical.older, [...paging, historical.before]);
$("newer").onclick = () => loadHistory(paging.at(-1), paging.slice(0, -1));
function node(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
function timeOf(stamp) {
  return new Date(stamp).toISOString().slice(11, 23);
}
function identity(e) {
  if (e.uid === undefined) return "—";
  return e.user ? e.user + " (" + e.uid + ")" : String(e.uid);
}
function show(row) {
  const box = $("evidence");
  box.replaceChildren();
  if (!row) {
    box.textContent = "No matching event.";
    return;
  }
  const proc = row.last_exec || row;
  function group(title, items) {
    const list = node("dl");
    for (const [label, value] of items) {
      if (value !== undefined && value !== null) list.append(node("dt", label), node("dd", value));
    }
    if (list.childElementCount) box.append(node("h3", title), list);
  }
  group("Observation", [
    ["Event", row.type],
    ["Observed UTC", row.observed_at],
    ["Outcome", row.outcome],
    ["PID", row.pid],
    ["PPID", row.ppid],
    ["Exit code", row.code],
    ["Signal", row.signal],
    ["Source", row.source],
  ]);
  group(row.last_exec ? "Last observed execution" : "Process identity", [
    ["Process", proc.name],
    ["Exec filename", proc.exec_filename],
    ["User / UID", proc.uid === undefined ? undefined : identity(proc)],
    [
      "Group / GID",
      proc.gid === undefined ? undefined : proc.group ? proc.group + " (" + proc.gid + ")" : proc.gid,
    ],
    ["Exec time", row.last_exec?.observed_at],
    ["PPID at exec", row.last_exec?.ppid],
    ["Test command", row.fixture_command],
  ]);
  if (row.type === "process.exec" && !row.fixture_command)
    box.append(node("p", "Command arguments were not collected."));
  if (row.last_exec)
    box.append(
      node("p", "User and parent describe the earlier exec. They may have changed since then."),
    );
  group("File activity", [
    ["Access", row.access],
    ["Inode", row.inode],
    ["Device", row.device_major === undefined ? undefined : row.device_major + ":" + row.device_minor],
  ]);
  group("TCP connection", [
    ["Family", row.family],
    ["Peer", row.peer_address],
    ["Port", row.peer_port],
    ["Linux errno", row.linux_errno],
  ]);
  if (row.ancestors?.length) {
    const path = [...row.ancestors].reverse().map((p) => (p.name || "PID") + " " + p.pid);
    path.push((proc.name || "PID") + " " + row.pid);
    box.append(
      node("h3", row.last_exec ? "Ancestry at last exec" : "Observed ancestry"),
      node("p", path.join(" → "), "chain"),
    );
  } else if (row.ppid != null || row.last_exec?.ppid != null)
    box.append(node("p", "Earlier parent activity was not matched in this session."));
  const ids = node("details");
  ids.append(node("summary", "Event identifiers"));
  for (const [label, value] of [
    ["Event", row.event_id],
    ["Session", row.session_id],
    ["Lifetime", row.entity_id],
    ["Parent lifetime", row.parent_entity_id || row.last_exec?.parent_entity_id],
    ["Cgroup", row.cgroup_id],
    ["Monotonic ns", row.ns],
  ]) {
    if (value !== undefined) ids.append(node("small", label), node("code", value));
  }
  box.append(ids);
}
function choose(row) {
  selected = row;
  $("follow").hidden = !selected;
  for (const tr of $("rows").rows) tr.classList.toggle("selected", tr.dataset.id === row?.event_id);
  show(row);
  if (matchMedia("(max-width:900px)").matches) $("details").scrollIntoView({ block: "start" });
}
function render() {
  if (!data) return;
  const test = filter === "tests";
  const search = $("search").value.trim().toLowerCase();
  const history = filter === "history";
  const records = (history ? (historical?.events ?? []) : test ? data.examples : data.events).filter(
    (e) =>
      (filter === "all" || history || test || e.type.startsWith(filter)) &&
      (!search || JSON.stringify(e).toLowerCase().includes(search)),
  );
  $("label").textContent = history ? "Encrypted history" : test ? "Verified test events" : "Live logs";
  $("shown").textContent = records.length + " matching";
  $("note").textContent = history
    ? "Search filters this page of up to 100 saved events. Select History again to see the newest records."
    : test
      ? "Pinned observations from one controlled VM run. Test commands are matched by timestamp, executable, PID and parent."
      : "Latest 500 events in memory · " +
        data.evicted.toLocaleString() +
        " older rows removed. Refreshes every 2 seconds.";
  $("empty").hidden = records.length !== 0;
  const rows = records.map((e) => {
    const tr = node("tr");
    tr.dataset.id = e.event_id;
    tr.classList.toggle("selected", e.event_id === (selected || records[0]).event_id);
    const image = e.last_exec || e;
    const action = node("button", e.type);
    action.type = "button";
    tr.onclick = () => choose(e);
    tr.insertCell().textContent = timeOf(e.observed_at);
    tr.insertCell().append(action);
    tr.insertCell().textContent = (image.name ? image.name + " · " : "") + e.pid;
    tr.insertCell().textContent = identity(image);
    tr.insertCell().append(
      node("span", e.outcome, e.outcome === "success" ? "good" : e.outcome === "failure" ? "warn" : ""),
    );
    return tr;
  });
  $("rows").replaceChildren(...rows);
  if (!selected) show(records[0]);
}
function reset() {
  selected = null;
  $("follow").hidden = true;
  document.querySelector(".scroller").scrollTop = 0;
  render();
}
$("follow").onclick = reset;
$("search").oninput = reset;
for (const b of document.querySelectorAll("nav button")) {
  b.onclick = () => {
    ++revision;
    filter = b.value;
    historical = null;
    paging = [];
    $("pages").hidden = filter !== "history";
    if (filter === "history") loadHistory(null, []);
    for (const other of document.querySelectorAll("nav button"))
      other.setAttribute("aria-pressed", String(other === b));
    reset();
  };
}
const inConsole = location.pathname === "/activity";
$("back").hidden = !inConsole;
async function update() {
  try {
    const url = inConsole
      ? "/api/live" + (data?.cursor ? "?cursor=" + encodeURIComponent(data.cursor) : "")
      : "/events";
    const r = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(4000) });
    if (inConsole && [401, 403].includes(r.status)) {
      data = selected = null;
      document.body.replaceChildren();
      location.replace("/");
      return;
    }
    if (!r.ok) throw Error();
    const incoming = await r.json();
    if (data && incoming.cursor.split("-")[0] !== data.cursor.split("-")[0]) {
      if (data.state === "History only" || incoming.state === "History only") {
        location.reload();
        return;
      }
      ++revision;
      historical = selected = null;
      $("follow").hidden = true;
      if (filter === "history") $("range").textContent = "Source changed. Select History again.";
    }
    data = incoming.events ? incoming : { ...data, ...incoming };
    $("history").hidden = data.retained == null;
    if (data.state === "History only") {
      document.querySelector("h1").textContent = "Saved VM activity";
      document.querySelector(".cards small").textContent = "Events saved";
      for (const tab of document.querySelectorAll("nav button")) tab.hidden = tab !== $("history");
      if (filter !== "history") $("history").click();
    }
    const h = data.health,
      age = h ? data.now - h.sampled : 0;
    const status =
      h && data.state === "Receiving"
        ? age > 15
          ? "Delayed"
          : age < -1
            ? "Clock ahead"
            : "Receiving"
        : data.state;
    $("state").textContent = status;
    $("state").className = status === "Receiving" ? "good" : "warn";
    $("fail").textContent = h ? h.failures : "—";
    $("total").textContent = (data.limit ? data.total : data.retained).toLocaleString();
    $("count").textContent = h ? h.written.toLocaleString() : "—";
    $("stamp").textContent = h ? timeOf(h.sampled * 1000).slice(0, 8) : "—";
    $("session").textContent = data.limit
      ? "Session " + data.sessions + " of " + data.limit
      : "Read-only history";
    $("endpoint").textContent = " · Endpoint " + data.endpoint;
    $("sync").textContent = "Checked " + timeOf(data.now * 1000).slice(0, 8) + " UTC";
    const key = data.cursor;
    if (key !== rendered) {
      render();
      rendered = key;
    }
  } catch {
    if (inConsole) {
      ++revision;
      data = historical = selected = rendered = null;
      $("rows").replaceChildren();
      $("evidence").replaceChildren();
      $("follow").hidden = true;
    }
    $("state").textContent = "Disconnected";
    $("state").className = "warn";
  }
  setTimeout(update, 2000);
}
update();
