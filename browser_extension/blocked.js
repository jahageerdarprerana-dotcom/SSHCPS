const params = new URLSearchParams(location.search);
const domain = params.get("domain") || "";
const allowed = new Set([
    "shop.local", "bank.local", "college.local",
    "example.local", "example.com"
]);

const el = id => document.getElementById(id);
el("domain").textContent = domain || "Unknown";

async function update() {
    try {
        const data = await chrome.storage.local.get("restrictionCache");
        const policy = (data.restrictionCache || []).find(
            p => p.domain === domain
        );

        const rules = await chrome.declarativeNetRequest.getDynamicRules();
        const ids = {
            "shop.local": 8101,
            "bank.local": 8102,
            "college.local": 8103,
            "example.com": 8104,
            "example.local": 8105
        };

        const enforced = allowed.has(domain) &&
            rules.some(r => r.id === ids[domain]);

        const expiry = policy ? Date.parse(policy.expires_at) : NaN;
        const remaining = Number.isFinite(expiry)
            ? Math.max(0, Math.ceil((expiry - Date.now()) / 1000))
            : 0;

        el("continue").disabled = true;

        if (remaining > 0) {
            const m = String(Math.floor(remaining / 60)).padStart(2, "0");
            const s = String(remaining % 60).padStart(2, "0");
            el("timer").textContent = m + ":" + s;
            el("progress").value = Math.min(120, remaining);
            el("status").textContent = enforced
                ? "Restriction active" : "Policy pending";
            el("message").textContent =
                "Automatic recovery will occur after policy expiry.";
        } else if (enforced) {
            el("timer").textContent = "00:00";
            el("progress").value = 0;
            el("status").textContent = "Recovery pending";
            el("message").textContent =
                "Waiting for restriction removal.";
        } else {
            el("timer").textContent = "--:--";
            el("progress").value = 0;
            el("status").textContent = "No active domain restriction";
            el("message").textContent =
                "Unsafe requests remain blocked. Safe browsing may resume.";
            el("continue").disabled = !allowed.has(domain);
        }
    } catch (error) {
        el("status").textContent = "Unable to verify policy";
        el("continue").disabled = true;
    }
}

el("continue").addEventListener("click", () => {
    if (!allowed.has(domain)) return;
    const protocol = domain.endsWith(".local") ? "http:" : "https:";
    location.replace(protocol + "//" + domain + "/");
});

update();
setInterval(update, 1000);
