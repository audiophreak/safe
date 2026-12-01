"use strict";
// The one-time launch token arrives in the URL fragment (never sent to the server in the URL, never
// in logs or Referer). Remove it from the address bar and history first, then exchange it once.
(function () {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const token = params.get("t");
  history.replaceState(null, "", "/auth/launch");
  const msg = document.getElementById("msg");
  if (!token) { msg.textContent = "No launch token. Run `safe open` again."; return; }
  fetch("/auth/launch", {
    method: "POST", credentials: "same-origin", cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: token })
  }).then(function (r) {
    if (r.ok) { window.location.replace("/"); }
    else { msg.textContent = "Sign-in failed (token expired or already used). Run `safe open` again."; }
  }).catch(function () { msg.textContent = "The SAFE service is not reachable."; });
})();
