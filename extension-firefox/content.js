(() => {
  const STATE = { picker: null };

  function visiblePasswordFields() {
    return [...document.querySelectorAll('input[type="password"]')].filter((el) => {
      const style = window.getComputedStyle(el);
      return style.display !== "none" && style.visibility !== "hidden" && el.offsetParent !== null;
    });
  }

  function usernameField(passwordField) {
    const form = passwordField.form;
    const scope = form || document;
    const candidates = [...scope.querySelectorAll('input[type="email"], input[type="text"], input[name*="user" i], input[autocomplete="username"]')];
    return candidates[0] || null;
  }

  function fill(entry) {
    const fields = visiblePasswordFields();
    if (!fields.length) return;
    const passwordField = fields[0];
    const userField = usernameField(passwordField);
    if (userField && entry.username) {
      userField.value = entry.username;
      userField.dispatchEvent(new Event("input", { bubbles: true }));
    }
    passwordField.value = entry.password || "";
    passwordField.dispatchEvent(new Event("input", { bubbles: true }));
  }

  function closePicker() {
    if (STATE.picker) {
      STATE.picker.remove();
      STATE.picker = null;
    }
  }

  function showPicker(entries, anchor) {
    closePicker();
    const box = document.createElement("div");
    box.className = "cdpw-picker";
    box.setAttribute("role", "listbox");
    if (!entries.length) {
      const empty = document.createElement("div");
      empty.className = "cdpw-empty";
      empty.textContent = "No matching logins";
      box.appendChild(empty);
    }
    entries.forEach((entry) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cdpw-item";
      btn.textContent = `${entry.title || "Login"} — ${entry.username || ""}`;
      btn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ action: "get", uuid: entry.uuid }, (full) => {
          if (full && full.ok && full.entry) fill(full.entry);
          closePicker();
        });
      });
      box.appendChild(btn);
    });
    const rect = anchor.getBoundingClientRect();
    box.style.top = `${window.scrollY + rect.bottom + 4}px`;
    box.style.left = `${window.scrollX + rect.left}px`;
    document.documentElement.appendChild(box);
    STATE.picker = box;
  }

  function attach(field) {
    if (field.dataset.cdpwBound) return;
    field.dataset.cdpwBound = "1";
    field.addEventListener("focus", () => {
      chrome.runtime.sendMessage({ action: "query", url: location.href }, (response) => {
        if (!response || !response.ok) return;
        showPicker(response.entries || [], field);
      });
    });
    const form = field.form;
    if (form && !form.dataset.cdpwCapture) {
      form.dataset.cdpwCapture = "1";
      form.addEventListener("submit", () => {
        const user = usernameField(field);
        const password = field.value;
        if (!password) return;
        chrome.runtime.sendMessage({
          action: "save",
          entry: {
            title: document.title || location.hostname,
            username: user ? user.value : "",
            password,
            url: location.origin,
            entry_type: "login",
          },
        });
      });
    }
  }

  function scan() {
    visiblePasswordFields().forEach(attach);
  }

  scan();
  const observer = new MutationObserver(scan);
  observer.observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener("click", (event) => {
    if (STATE.picker && !STATE.picker.contains(event.target)) closePicker();
  });
})();
