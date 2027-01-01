"use strict";

const el = id => document.getElementById(id);
const panels = ["start", "pair", "passkey", "ready", "subscription", "verify"];
const steps = Array.from(document.querySelectorAll("ol li"));
let pending;
let busy = false;
let expires;
let generation = 0;

function clearPrivate() {
  pending = null;
  el("request").textContent = "";
  el("settings").replaceChildren();
  el("proof").value = "";
  el("subject").value = "";
  el("keys").replaceChildren();
  el("devices").replaceChildren();
  el("manage").open = false;
}

function show(panel, index, heading, message) {
  panels.forEach(id => { el(id).hidden = id !== panel; });
  steps.forEach((step, i) => {
    step.classList.toggle("done", i < index);
    if (i === index) step.setAttribute("aria-current", "step");
    else step.removeAttribute("aria-current");
  });
  el("end").hidden = panel === "start";
  el("heading").textContent = heading;
  el("status").textContent = message;
  el("heading").focus();
}

async function send(path, body) {
  const reply = await fetch("/setup/" + path, {
    method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
  });
  if (!reply.ok) throw new Error();
  return reply.json();
}

function reset() {
  generation++;
  clearTimeout(expires);
  clearPrivate();
  el("again").hidden = el("error").hidden = true;
  show("start", 0, "Set up your account", "Start or resume with your approved identity.");
}

function timer() {
  clearTimeout(expires);
  expires = setTimeout(reset, 300000);
}

function list(id, items, action) {
  const name = id === "keys" ? "Passkey" : "Device";
  for (const target of items) {
    const row = document.createElement("li");
    row.textContent = name + " · " + target.slice(-8);
    if (items.length > 1) {
      const remove = document.createElement("button");
      remove.textContent = "Remove";
      remove.className = "secondary";
      remove.onclick = () => {
        if (confirm("Remove this " + name.toLowerCase() + " ending in " + target.slice(-8) + "?")) {
          run(() => send("step", {action, target}));
        }
      };
      row.append(remove);
    }
    el(id).append(row);
  }
}

function render(data) {
  clearPrivate();
  if (data.action === "pair") {
    timer();
    show("pair", 0, "Confirm this browser", "This pairing request expires in five minutes.");
    el("request").textContent = JSON.stringify(data);
  } else if (data.status === "create" || data.status === "verify") {
    pending = data;
    const create = data.status === "create";
    show("passkey", 1, create ? "Create a passkey" : "Verify your passkey",
      create ? "Save a passkey on your device. You’ll use it once to verify it." :
      "Confirm with your authenticator to continue. The request expires in one minute.");
    el("continue").textContent = create ? "Create passkey" : "Verify passkey";
  } else if (data.status === "ready") {
    const done = data.devices.length > 0;
    show("ready", done ? 3 : 2, done ? "Both checks passed" : "Connect notifications",
      done ? "You have a verified passkey and a private ntfy device." :
      "Install ntfy on your device. Keep the app open while you connect it.");
    el("activate").hidden = !done || !data.initial;
    el("subscribe").textContent = done ? "Add another device" : "Set up ntfy";
    list("keys", data.keys, "remove");
    list("devices", data.devices.map(device => device.route), "withdraw");
    if (data.sent) render({status: "sent"});
  } else if (data.status === "subscribe") {
    show("subscription", 2, "Subscribe in ntfy", "Use these details for your device only.");
    for (const [name, label] of [["server","Server"], ["username","Username"], ["password","Password"], ["topic","Topic"]]) {
      const term = document.createElement("dt");
      const value = document.createElement("dd");
      term.textContent = label;
      value.textContent = data.subscription[name];
      el("settings").append(term, value);
    }
  } else if (data.status === "sent") {
    show("verify", 2, "Check your device", "Paste the verification code from your private ntfy notification.");
  } else throw new Error();
}

async function run(operation) {
  if (busy) return;
  busy = true;
  const current = generation;
  el("again").hidden = el("error").hidden = true;
  document.querySelectorAll("button").forEach(button => { button.disabled = true; });
  try {
    const result = await operation();
    if (current === generation) render(result);
  } catch {
    if (current !== generation) return;
    el("error").hidden = false;
    el("error").textContent = "Couldn’t confirm this step. Check your session and connection. If it expired, start again using the same identity.";
    el("again").hidden = !el("pair").hidden || !el("start").hidden;
  } finally {
    busy = false;
    document.querySelectorAll("button").forEach(button => { button.disabled = false; });
  }
}

function action(name) {
  run(() => send("step", {action:name}));
}

el("site").textContent = location.host;
el("start-button").onclick = () => run(() => send("start", {subject:el("subject").value.trim()}));
el("connect").onclick = () => action("connect");
el("again").onclick = () => action("connect");
el("resume").onclick = () => { timer(); action("connect"); };
el("add").onclick = () => action("add");
el("subscribe").onclick = () => action("subscribe");
el("challenge").onclick = () => action("challenge");
el("confirm").onclick = () => run(() => {
  const proof = el("proof").value.trim();
  el("proof").value = "";
  return send("step", {action:"confirm", proof});
});
el("continue").onclick = () => run(async () => {
  const request = pending;
  const options = request.options.publicKey;
  const credential = request.status === "create"
    ? await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)})
    : await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)});
  return send("step", {token:request.token, response:credential.toJSON()});
});
el("end").onclick = async () => {
  reset();
  await send("end", {}).catch(() => {});
};
window.addEventListener("pagehide", reset);
reset();
