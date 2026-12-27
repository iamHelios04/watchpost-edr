"use strict";
const $ = (id) => document.getElementById(id);
let data,
  selected,
  filter = "all",
  rendered;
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
  const records = (test ? data.examples : data.events).filter(
    (e) =>
      (filter === "all" || test || e.type.startsWith(filter)) &&
      (!search || JSON.stringify(e).toLowerCase().includes(search)),
  );
  $("label").textContent = test ? "Verified test events" : "Live logs";
  $("shown").textContent = records.length + " matching";
  $("note").textContent = test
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
    filter = b.value;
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
      selected = null;
      $("follow").hidden = true;
    }
    data = incoming.events ? incoming : { ...data, ...incoming };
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
    $("total").textContent = data.total.toLocaleString();
    $("count").textContent = h ? h.written.toLocaleString() : "—";
    $("stamp").textContent = h ? timeOf(h.sampled * 1000).slice(0, 8) : "—";
    $("session").textContent = "Session " + data.sessions + " of " + data.limit;
    $("endpoint").textContent = " · Endpoint " + data.endpoint;
    $("sync").textContent = "Checked " + timeOf(data.now * 1000).slice(0, 8) + " UTC";
    const key = data.cursor;
    if (key !== rendered) {
      render();
      rendered = key;
    }
  } catch {
    if (inConsole) {
      data = selected = rendered = null;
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
