"use strict";
// Minimal M1 monitor. All untrusted values are rendered with textContent (never innerHTML).
(function () {
  let csrf = null, selected = null, source = null;
  const $ = (id) => document.getElementById(id);

  function api(path, opts) {
    opts = opts || {};
    const headers = { "Accept": "application/json" };
    if (opts.method === "POST") { headers["Content-Type"] = "application/json"; headers["X-SAFE-CSRF"] = csrf; }
    return fetch(path, { method: opts.method || "GET", credentials: "same-origin", cache: "no-store",
      headers: headers, body: opts.body ? JSON.stringify(opts.body) : undefined })
      .then((r) => r.json().then((j) => ({ ok: r.ok, status: r.status, body: j })));
  }

  function row(cells, onClick) {
    const tr = document.createElement("tr");
    cells.forEach((c) => { const td = document.createElement("td"); td.textContent = String(c); tr.appendChild(td); });
    const td = document.createElement("td"); const b = document.createElement("button");
    b.type = "button"; b.textContent = "Select"; b.addEventListener("click", onClick); td.appendChild(b);
    tr.appendChild(td); return tr;
  }

  function refreshList() {
    api("/api/v1/assessments").then((r) => {
      const tb = $("assessments"); tb.replaceChildren();
      (r.body.assessments || []).forEach((a) => tb.appendChild(
        row([a.id, a.target, a.depth, a.state + (a.simulated ? " (simulated)" : "")], () => select(a.id))));
    });
  }

  function refreshStatus() {
    if (!selected) return;
    api("/api/v1/assessments/" + encodeURIComponent(selected)).then((r) => {
      $("status").textContent = JSON.stringify(r.body, null, 2);
      const st = r.body.state || "";
      $("stop").disabled = !["QUEUED", "PREPARING", "RUNNING", "WAITING_FOR_APPROVAL", "WAITING_FOR_DEPENDENCY"].includes(st);
      $("resume").disabled = !["STOPPED", "INTERRUPTED"].includes(st);
    });
  }

  function select(id) {
    selected = id; $("selected").textContent = id; $("events").replaceChildren();
    if (source) source.close();
    source = new EventSource("/api/v1/assessments/" + encodeURIComponent(id) + "/events/stream");
    source.onopen = () => { $("stream-state").textContent = "(connected)"; };
    source.onerror = () => { $("stream-state").textContent = "(reconnecting — events replay from the last id)"; };
    source.onmessage = append;
    ["state", "phase", "work_unit", "worker_start", "worker_exit", "progress", "heartbeat", "warning", "error",
     "checkpoint", "supervision", "reconciliation", "cleanup", "model_usage", "resource", "log"]
      .forEach((t) => source.addEventListener(t, append));
    refreshStatus();
  }

  function append(ev) {
    const li = document.createElement("li");
    let text = ev.data;
    try { const d = JSON.parse(ev.data); text = d.seq + " " + d.type + " " + JSON.stringify(d.payload); } catch (e) { /* keep raw */ }
    li.textContent = text; $("events").appendChild(li);
    while ($("events").children.length > 500) $("events").removeChild($("events").firstChild);
    if (ev.type === "state") { refreshStatus(); refreshList(); }
  }

  document.addEventListener("DOMContentLoaded", () => {
    api("/auth/session").then((r) => {
      if (!r.ok) { $("auth-required").hidden = false; return; }
      csrf = r.body.csrf_token; $("app").hidden = false;
      api("/api/v1/service").then((s) => { $("service").textContent = JSON.stringify(s.body, null, 2); });
      refreshList(); setInterval(refreshStatus, 5000);
    });
    $("stop").addEventListener("click", () => {
      if (selected && window.confirm("Stop this assessment gracefully?")) {
        api("/api/v1/assessments/" + encodeURIComponent(selected) + "/stop", { method: "POST", body: {} }).then(refreshStatus);
      }
    });
    $("resume").addEventListener("click", () => {
      if (selected) api("/api/v1/assessments/" + encodeURIComponent(selected) + "/resume", { method: "POST", body: {} }).then(refreshStatus);
    });
  });
})();
