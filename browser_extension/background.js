const API = "http://127.0.0.1:5003";
const activity = new Map();

async function report(domain, protocol, eventType, extra = {}) {
    const config = await chrome.storage.local.get([
        "enabled", "browser", "apiKey"
    ]);

    if (!config.enabled || !config.apiKey) return;

    try {
        const response = await fetch(API + "/api/browser-event", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + config.apiKey
            },
            body: JSON.stringify({
                browser: config.browser || "Chromium",
                domain,
                protocol,
                event_type: eventType,
                timestamp: new Date().toISOString(),
                ...extra
            })
        });

        await chrome.storage.local.set({
            connection: response.ok ? "Connected" : "API error",
            lastDomain: domain
        });
    } catch (error) {
        await chrome.storage.local.set({
            connection: "Disconnected"
        });
    }
}

chrome.webNavigation.onCommitted.addListener(async (details) => {
    if (details.frameId !== 0) return;

    const url = new URL(details.url);

    if (!["http:", "https:"].includes(url.protocol)) return;

    await report(url.hostname, url.protocol, "NAVIGATION");
});

chrome.webRequest.onCompleted.addListener(async (details) => {
    if (details.tabId < 0) return;

    const config = await chrome.storage.local.get("enabled");
    if (!config.enabled) return;

    const count = activity.get(details.tabId) || 0;
    activity.set(details.tabId, count + 1);

}, {
    urls: ["http://*/*", "https://*/*"]
});

chrome.tabs.onRemoved.addListener(tabId => {
    activity.delete(tabId);
});

async function monitorTabs() {
    const config = await chrome.storage.local.get("enabled");

    if (!config.enabled) {
        activity.clear();
        return;
    }

    const tabs = await chrome.tabs.query({});

    for (const tab of tabs) {
        if (!tab.url) continue;

        try {
            const url = new URL(tab.url);

            if (!["http:", "https:"].includes(url.protocol))
                continue;

            const count = activity.get(tab.id) || 0;
            activity.delete(tab.id);

            await report(
                url.hostname,
                url.protocol,
                "TAB_ACTIVITY",
                {
                    tab_status: tab.active ? "ACTIVE" : "BACKGROUND",
                    request_count: count,
                    audible: Boolean(tab.audible)
                }
            );
        } catch (error) {
            console.error("Tab monitoring error", error);
        }
    }
}

chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === "sshcps-monitor") {
        monitorTabs();
    }
});

async function startMonitoring() {
    const alarm = await chrome.alarms.get("sshcps-monitor");

    if (!alarm) {
        await chrome.alarms.create("sshcps-monitor", {
            delayInMinutes: 0.5,
            periodInMinutes: 1
        });
    }
}

chrome.runtime.onInstalled.addListener(startMonitoring);
chrome.runtime.onStartup.addListener(startMonitoring);

startMonitoring();

// SSHCPS Browser Response and Self-Healing

const CONTROLLED_DOMAINS = {
    "shop.local": 8101,
    "bank.local": 8102,
    "college.local": 8103,
    "example.com": 8104,
    "example.local": 8105
};

let syncingRestrictions = false;

async function acknowledgeResponse(config, domain, action) {
    try {
        await fetch(API + "/api/browser-response-ack", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + config.apiKey
            },
            body: JSON.stringify({
                browser: config.browser || "Chromium",
                domain,
                action
            })
        });
    } catch (error) {
        console.error("Response acknowledgement failed", error);
    }
}

async function syncRestrictions() {
    if (syncingRestrictions) {
    setTimeout(() => syncRestrictions(), 500);
    return;
}
    syncingRestrictions = true;

    try {
        const config = await chrome.storage.local.get([
            "enabled", "browser", "apiKey",
            "restrictionCache"
        ]);

        const managedIds = Object.values(CONTROLLED_DOMAINS);

        const existing = (
            await chrome.declarativeNetRequest.getDynamicRules()
        ).filter(rule => managedIds.includes(rule.id));

        let policies = config.restrictionCache || [];

        if (!config.enabled || !config.apiKey) {
            policies = [];
        } else {
            try {
                const response = await fetch(
                    API + "/api/browser-restrictions?browser=" +
                    encodeURIComponent(config.browser || "Chromium"),
                    {
                        headers: {
                            "Authorization": "Bearer " + config.apiKey
                        }
                    }
                );

                if (response.ok) {
                    const result = await response.json();
                    if (Array.isArray(result)) policies = result;
                }
            } catch (error) {
                console.error("Restriction API unavailable", error);
            }
        }

        policies = policies.filter(policy =>
            Object.hasOwn(CONTROLLED_DOMAINS, policy.domain) &&
            Date.parse(policy.expires_at) > Date.now()
        );

        await chrome.storage.local.set({
            restrictionCache: policies
        });

        const desired = new Map();

        for (const policy of policies) {
            const id = CONTROLLED_DOMAINS[policy.domain];

            desired.set(id, {
                id,
                priority: 100,
                action: {type: "block"},
                condition: {
                    urlFilter: "||" + policy.domain + "^",
                    resourceTypes: ["main_frame", "sub_frame"]
                }
            });
        }

        const existingIds = new Set(
            existing.map(rule => rule.id)
        );

        const removeRuleIds = existing
            .filter(rule => !desired.has(rule.id))
            .map(rule => rule.id);

        const addRules = [...desired.values()]
            .filter(rule => !existingIds.has(rule.id));

        if (removeRuleIds.length || addRules.length) {
            await chrome.declarativeNetRequest.updateDynamicRules({
                removeRuleIds,
                addRules
            });
        }

        for (const [domain, id] of Object.entries(CONTROLLED_DOMAINS)) {
            if (addRules.some(rule => rule.id === id)) {
                console.log("SSHCPS BLOCK APPLIED:", domain);

                await acknowledgeResponse(
                    config, domain, "BLOCK_APPLIED"
                );
            }

            if (removeRuleIds.includes(id)) {
                console.log("SSHCPS BLOCK REMOVED:", domain);

                await acknowledgeResponse(
                    config, domain, "BLOCK_REMOVED"
                );
            }
        }

        await chrome.storage.local.set({
            activeRestrictions: policies.map(p => p.domain)
        });

    } catch (error) {
        console.error("SSHCPS response error", error);
    } finally {
        syncingRestrictions = false;
    }
}

async function startResponseMonitoring() {
    const alarm = await chrome.alarms.get("sshcps-response");

    if (!alarm) {
        await chrome.alarms.create("sshcps-response", {
            delayInMinutes: 0.5,
            periodInMinutes: 0.5
        });
    }

    await syncRestrictions();
}

chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === "sshcps-response") {
        syncRestrictions();
    }
});

chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" &&
        (changes.enabled || changes.apiKey || changes.browser)) {
        syncRestrictions();
    }
});

chrome.runtime.onInstalled.addListener(startResponseMonitoring);
chrome.runtime.onStartup.addListener(startResponseMonitoring);

startResponseMonitoring();


// SSHCPS REQUEST CORRELATION

chrome.webRequest.onCompleted.addListener(
    async (details) => {
        if (details.tabId < 0) return;
        if (details.statusCode !== 403) return;

        const url = new URL(details.url);

        const registeredDomains = [
            "shop.local",
            "bank.local",
            "college.local"
        ];

        if (!registeredDomains.includes(url.hostname)) return;

        const header = (details.responseHeaders || []).find(
            h => h.name.toLowerCase() === "x-sshcps-request-id"
        );

        if (!header || !header.value) return;

        const requestId = header.value.trim();

        if (!/^[a-f0-9]{32}$/i.test(requestId)) return;

        const config = await chrome.storage.local.get([
            "enabled", "browser", "apiKey"
        ]);

        if (!config.enabled || !config.apiKey) return;

        try {
            const response = await fetch(
                API + "/api/browser-threat-correlation",
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "Authorization": "Bearer " + config.apiKey
                    },
                    body: JSON.stringify({
                        browser: config.browser || "Chromium",
                        domain: url.hostname,
                        request_id: requestId,
                        status_code: details.statusCode
                    })
                }
            );

            console.log(
                "SSHCPS threat correlation:",
                url.hostname,
                requestId,
                response.status
            );

        } catch (error) {
            console.error("Threat correlation error:", error);
        }
    },
    {
        urls: [
            "http://shop.local/*",
            "http://bank.local/*",
            "http://college.local/*"
        ]
    },
    ["responseHeaders"]
);


// SSHCPS URL BLOCK REPORTING
chrome.declarativeNetRequest.onRuleMatchedDebug.addListener(
    async (info) => {
        if (info.rule.ruleId !== 9001 ||
            info.rule.rulesetId !== "sshcps_url_guard") return;

        const url = new URL(info.request.url);

        await report(
            url.hostname,
            url.protocol,
            "URL_BLOCKED"
        );
        await syncRestrictions();
    }
);




// SSHCPS CUSTOM SECURITY PAGE

chrome.webNavigation.onErrorOccurred.addListener(async details => {
    if (details.frameId !== 0 || details.tabId < 0) return;
    if (details.error !== "net::ERR_BLOCKED_BY_CLIENT") return;

    try {
        const url = new URL(details.url);

        if (!Object.hasOwn(CONTROLLED_DOMAINS, url.hostname)) return;

        const rules = await chrome.declarativeNetRequest.getDynamicRules();

        const domainBlocked = rules.some(
            r => r.id === CONTROLLED_DOMAINS[url.hostname]
        );

        const scriptBlocked = /(%3c|<)[ ]*script/i.test(
            url.pathname + url.search
        );

        if (!domainBlocked && !scriptBlocked) return;

        const warning = chrome.runtime.getURL("blocked.html") +
            "?domain=" + encodeURIComponent(url.hostname);

        await chrome.tabs.update(details.tabId, {url: warning});

    } catch (error) {
        console.error("SSHCPS warning page:", error);
    }
});

