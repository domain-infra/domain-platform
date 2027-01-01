"use strict";

const byId = id => document.getElementById(id);
const buttons = Array.from(document.querySelectorAll("button"));
const date = seconds => new Date(seconds * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
let review = null;
let expiry = 0;
let busy = false;

byId("site").textContent = "Passkey sign-in · " + location.host;

function reset(heading, message) {
  clearTimeout(expiry);
  review = null;
  byId("duties").replaceChildren();
  byId("details").hidden = true;
  byId("metadata").replaceChildren();
  byId("terms").replaceChildren();
  byId("description").textContent = "";
  byId("expiry").textContent = "";
  byId("heading").textContent = heading;
  byId("eyebrow").textContent = "Domain approvals";
  byId("status").textContent = message;
  byId("open").hidden = false;
  byId("open").textContent = "Check with passkey";
  byId("deny").hidden = byId("approve").hidden = true;
}

function fields(id, items) {
  const parent = byId(id);
  parent.replaceChildren();
  for (const [key, value] of Object.entries(items)) {
    const row = document.createElement("div");
    const label = document.createElement("dt");
    const text = document.createElement("dd");
    label.textContent = key;
    text.textContent = String(value);
    row.append(label, text);
    parent.append(row);
  }
}

function show(data) {
  const {metadata, requester_supplied} = data.statement;
  review = {token: data.token, fingerprint: data.statement.fingerprint};
  byId("eyebrow").textContent = "Pending review";
  byId("heading").textContent = "Review access";
  byId("status").textContent = "Check the owner and permissions. Confirm your choice with your passkey.";
  fields("metadata", {operation: metadata.operation, requester: metadata.requester, owner: metadata.owner,
    request: metadata.id, created: date(metadata.created), expires: date(metadata.expires)});
  fields("terms", metadata.terms);
  byId("comment").hidden = !requester_supplied.description;
  byId("description").textContent = requester_supplied.description;
  byId("expiry").textContent =
    "If approved, the owner must use this decision by " + date(data.until) +
    ". The request terms govern how long access lasts.";
  byId("details").hidden = byId("deny").hidden = byId("approve").hidden = false;
  byId("open").hidden = true;
  expiry = setTimeout(() => reset("Review expired", "Check for a current request."), 120000);
}

async function post(path, message) {
  const reply = await fetch(path, {method: "POST", credentials: "same-origin", cache: "no-store",
    redirect: "error", headers: {"Content-Type": "application/json"}, body: JSON.stringify(message)});
  if (!reply.ok) throw new Error();
  return reply.json();
}

function choose(data) {
  reset("Choose a resource", "Select the owner whose requests you want to review.");
  byId("open").hidden = true;
  for (const resource of data.resources) {
    const button = document.createElement("button");
    button.textContent = resource;
    button.addEventListener("click", () => verify(null, {resource, token: data.token}));
    byId("duties").append(button);
  }
  expiry = setTimeout(() => reset("Sign in again", "Your selection expired."), 120000);
}

async function verify(outcome, choice) {
  if (busy || (outcome && !review)) return;
  busy = true;
  buttons.forEach(button => { button.disabled = true; });
  byId("status").textContent = "Waiting for your passkey…";
  try {
    const action = outcome ? {...review, outcome} : {};
    byId("duties").replaceChildren();
    let data = await post("/begin", choice || action);
    if (!choice) {
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(data.options.publicKey);
      const credential = await navigator.credentials.get({publicKey});
      data = await post("/complete", {token: data.token, assertion: credential.toJSON()});
    }
    if (data.status === "choose" && !outcome) choose(data);
    else if (data.status === "pending" && !outcome) show(data);
    else if (data.status === "empty" && !outcome) reset("All caught up", "No requests are waiting for your review.");
    else if (data.status === "approved" && outcome === "approve") reset("Request approved", "The owner recorded your approval.");
    else if (data.status === "denied" && outcome === "deny") reset("Request denied", "The owner recorded your denial.");
    else throw new Error();
  } catch {
    if (outcome) reset("Decision unconfirmed", "Check the owner’s records before attempting another decision.");
    else reset("Review unavailable", "Use the enrolled passkey or contact the resource owner.");
  } finally {
    busy = false;
    buttons.forEach(button => { button.disabled = false; });
  }
}

byId("open").addEventListener("click", () => verify(null));
for (const action of ["approve", "deny"]) byId(action).addEventListener("click", () => verify(action));
window.addEventListener("pagehide", () => reset("Review access", "Sign in again to see the current request."));
