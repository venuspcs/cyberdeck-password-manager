const statusEl = document.getElementById("status");
const unlockPanel = document.getElementById("unlock-panel");
const mainPanel = document.getElementById("main-panel");
const entriesEl = document.getElementById("entries");
const emptyEl = document.getElementById("empty");
const errorEl = document.getElementById("unlock-error");
const generatedEl = document.getElementById("generated");

function send(message) {
  return new Promise((resolve) => chrome.runtime.sendMessage(message, resolve));
}

function setLocked(locked) {
  statusEl.textContent = locked ? "Locked" : "Unlocked";
  statusEl.className = "status " + (locked ? "locked" : "unlocked");
  unlockPanel.hidden = !locked;
  mainPanel.hidden = locked;
}

async function refresh() {
  const status = await send({ action: "status" });
  const locked = !status || status.locked !== false;
  setLocked(locked);
  if (!locked) await search();
}

async function search() {
  const query = document.getElementById("search").value;
  const response = await send({ action: "query", query });
  entriesEl.innerHTML = "";
  const entries = (response && response.entries) || [];
  emptyEl.hidden = entries.length > 0;
  entries.forEach((entry) => {
    const li = document.createElement("li");
    li.tabIndex = 0;
    li.textContent = `${entry.title || "Login"} — ${entry.username || ""}`;
    li.addEventListener("click", async () => {
      const full = await send({ action: "get", uuid: entry.uuid });
      if (full && full.ok && full.entry && full.entry.password) {
        await navigator.clipboard.writeText(full.entry.password);
      }
    });
    entriesEl.appendChild(li);
  });
}

document.getElementById("unlock").addEventListener("click", async () => {
  const password = document.getElementById("master").value;
  const response = await send({ action: "unlock", password });
  if (!response || !response.ok) {
    errorEl.hidden = false;
    errorEl.textContent = (response && response.error) || "Unlock failed";
    return;
  }
  errorEl.hidden = true;
  await refresh();
});

document.getElementById("search").addEventListener("input", search);
document.getElementById("lock").addEventListener("click", async () => {
  await send({ action: "lock" });
  await refresh();
});
document.getElementById("generate").addEventListener("click", async () => {
  const response = await send({ action: "generate", options: { length: 20 } });
  if (response && response.password) {
    generatedEl.hidden = false;
    generatedEl.textContent = response.password;
    await navigator.clipboard.writeText(response.password);
  }
});
document.getElementById("copy-totp").addEventListener("click", async () => {
  const first = entriesEl.querySelector("li");
  if (!first) return;
  const response = await send({ action: "query", query: document.getElementById("search").value });
  const entry = response && response.entries && response.entries[0];
  if (!entry) return;
  const totp = await send({ action: "totp", uuid: entry.uuid });
  if (totp && totp.code) await navigator.clipboard.writeText(totp.code);
});
function refreshThemeButton() {
  const dark = document.body.classList.contains("dark");
  const button = document.getElementById("theme");
  button.textContent = dark ? "Light Mode" : "Dark Mode";
  button.title = dark ? "Switch to Light Mode" : "Switch to Dark Mode";
}

document.getElementById("theme").addEventListener("click", () => {
  document.body.classList.toggle("dark");
  document.body.classList.toggle("light", !document.body.classList.contains("dark"));
  refreshThemeButton();
});

const params = new URLSearchParams(window.location.search);
if (params.get("theme") === "dark") {
  document.body.classList.add("dark");
  document.body.classList.remove("light");
} else if (params.get("theme") === "light") {
  document.body.classList.add("light");
  document.body.classList.remove("dark");
} else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
  document.body.classList.add("dark");
}
refreshThemeButton();

if (params.get("preview") === "unlocked") {
  setLocked(false);
  emptyEl.hidden = true;
  [
    ["Mail", "alex"],
    ["Bank", "alex.navy"],
    ["Home Wi-Fi", ""],
  ].forEach(([title, username]) => {
    const li = document.createElement("li");
    li.tabIndex = 0;
    li.textContent = username ? `${title} — ${username}` : title;
    entriesEl.appendChild(li);
  });
} else {
  refresh();
}
