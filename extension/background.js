const HOST = "org.cyberdeck.passwords";

function sendNative(message) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(HOST, message, (response) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message, locked: true });
          return;
        }
        resolve(response || { ok: false, error: "Empty native reply" });
      });
    } catch (err) {
      resolve({ ok: false, error: String(err), locked: true });
    }
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  sendNative(message).then(sendResponse);
  return true;
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({ theme: "system" });
});
