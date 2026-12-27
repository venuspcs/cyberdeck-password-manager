const HOST = "org.cyberdeck.passwords";
const api = globalThis.browser || globalThis.chrome;

function sendNative(message) {
  return new Promise((resolve) => {
    try {
      api.runtime.sendNativeMessage(HOST, message, (response) => {
        if (api.runtime.lastError) {
          resolve({ ok: false, error: api.runtime.lastError.message, locked: true });
          return;
        }
        resolve(response || { ok: false, error: "Empty native reply" });
      });
    } catch (err) {
      resolve({ ok: false, error: String(err), locked: true });
    }
  });
}

async function setPrivacy(name, value) {
  try {
    const setting = api.privacy && api.privacy.services && api.privacy.services[name];
    if (!setting || !setting.set) return;
    await setting.set({ value });
  } catch (_err) {
    // Browser policy or missing permission. Settings shows the helper command.
  }
}

async function applyPasswordTakeover() {
  const status = await sendNative({ action: "status" });
  const replace = Boolean(status && status.replace_browser_passwords);
  await setPrivacy("passwordSavingEnabled", !replace);
  await setPrivacy("autofillCreditCardEnabled", !replace);
  await setPrivacy("autofillAddressEnabled", !replace);
  await api.storage.local.set({ replaceBrowserPasswords: replace });
}

api.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  sendNative(message).then(sendResponse);
  return true;
});

api.runtime.onInstalled.addListener(() => {
  api.storage.local.set({ theme: "system" });
  applyPasswordTakeover();
});

api.runtime.onStartup.addListener(() => {
  applyPasswordTakeover();
});

applyPasswordTakeover();
