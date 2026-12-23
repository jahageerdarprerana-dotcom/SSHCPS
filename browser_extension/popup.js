const browser = document.getElementById("browser");
const apiKey = document.getElementById("apiKey");
const enabled = document.getElementById("enabled");
const status = document.getElementById("status");

chrome.storage.local.get(null, (config) => {
    browser.value = config.browser || "Chrome";
    apiKey.value = config.apiKey || "";
    enabled.checked = config.enabled === true;
    status.textContent = config.connection || "Disconnected";

    document.getElementById("domain").textContent =
        "Last website: " + (config.lastDomain || "None");
});

document.getElementById("save").addEventListener("click", async () => {
    await chrome.storage.local.set({
        browser: browser.value,
        apiKey: apiKey.value.trim(),
        enabled: enabled.checked
    });

    status.textContent = "Settings saved";
});
