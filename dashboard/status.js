"use strict";

const REFRESH_MS = 30000;
const TIMEOUT_MS = 15000;
const STATES = { online: "Online", degraded: "Degraded", offline: "Offline", unknown: "Unknown" };
const CREDENTIALS = { valid: "Accepted", rejected: "Rejected", unknown: "Unknown" };
const GATEWAY = { connected: "Connected", not_connected: "Not connected", not_monitored: "Not monitored" };

const summary = document.getElementById("summary");
const button = document.getElementById("refresh");
let timer;
let busy = false;

function setText(id, text) {
  document.getElementById(id).textContent = text;
}

function renderService(card, service) {
  const state = STATES[service.status] ? service.status : "unknown";
  card.dataset.state = state;
  card.querySelector(".state").textContent = STATES[state];
  card.querySelector(".ms").textContent = service.response_ms ?? "\u2013";
  card.querySelector(".detail").textContent = service.detail;
}

function renderSummary(state, title, note) {
  summary.dataset.state = state;
  setText("summary-title", title);
  setText("summary-note", note);
}

function render(services) {
  for (const card of document.querySelectorAll(".service")) {
    renderService(card, services[card.dataset.service]);
  }
  const bot = services.discord_bot;
  setText("bot-credentials", CREDENTIALS[bot.credentials] || "Unknown");
  setText("bot-gateway", GATEWAY[bot.gateway] || "Unknown");

  const states = Object.values(services).map((s) => s.status);
  const othersOnline = services.website.status === "online" && services.auth.status === "online";
  if (states.includes("offline")) {
    renderSummary("offline", "Service disruption", "At least one AXION service is offline.");
  } else if (states.every((s) => s === "online")) {
    renderSummary("online", "All systems operational", "Every AXION service passed its latest check.");
  } else if (othersOnline && bot.credentials === "valid" && bot.gateway === "not_monitored") {
    renderSummary("degraded", "Website and authentication operational",
      "The Discord bot's live connection is not verified.");
  } else {
    renderSummary("degraded", "Some services need attention", "See the details below.");
  }
}

function renderFailure(note) {
  for (const card of document.querySelectorAll(".service")) {
    renderService(card, { status: "unknown", response_ms: null, detail: "No current result." });
  }
  setText("bot-credentials", "Unknown");
  setText("bot-gateway", "Unknown");
  renderSummary("unknown", "Status unavailable", note);
}

async function refresh() {
  if (busy) return;
  busy = true;
  clearTimeout(timer);
  button.disabled = true;
  button.textContent = "Checking";
  try {
    const response = await fetch("/api/status", { cache: "no-store", signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (response.status === 429) {
      // Keep the last results on screen; they are still the newest we have.
      setText("summary-note", "Too many refreshes. Trying again shortly.");
    } else {
      if (!response.ok) throw new Error("bad response");
      render((await response.json()).services);
      setText("last-checked", new Date().toLocaleTimeString());
    }
  } catch {
    renderFailure("Could not reach the status service. Retrying automatically.");
  } finally {
    busy = false;
    button.disabled = false;
    button.textContent = "Refresh";
    timer = setTimeout(refresh, REFRESH_MS);
  }
}

button.addEventListener("click", refresh);
// Background tabs throttle timers, so catch up as soon as the page is visible.
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refresh();
});
refresh();
