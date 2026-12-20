const API_BASE = window.location.origin;
const ALERTS_URL = `${API_BASE}/alerts`;
const CASES_URL = `${API_BASE}/cases`;
const INVESTIGATE_URL = `${API_BASE}/investigate`;

const PAGE_SIZE = 20;

// ==================================================
// ANALYST LOGIN (session token)
// ==================================================

const nativeFetch = window.fetch.bind(window);

let sessionToken = sessionStorage.getItem("soc_session_token") || "";
let ANALYST_NAME = sessionStorage.getItem("soc_username") || "";
let loginPromise = null;

const loginOverlay = document.getElementById("login-overlay");
const loginForm = document.getElementById("login-form");
const loginError = document.getElementById("login-error");
const loginSubmit = document.getElementById("login-submit");
const currentUserLabel = document.getElementById("current-user");
const logoutButton = document.getElementById("logout-button");

function updateUserDisplay() {
    if (currentUserLabel) {
        currentUserLabel.textContent = ANALYST_NAME
            ? `Signed in as ${ANALYST_NAME}`
            : "Not signed in";
    }

    if (logoutButton) {
        logoutButton.hidden = !ANALYST_NAME;
    }
}

function setSession(token, username) {
    sessionToken = token;
    ANALYST_NAME = username;
    sessionStorage.setItem("soc_session_token", token);
    sessionStorage.setItem("soc_username", username);
    updateUserDisplay();
}

function clearSession() {
    sessionToken = "";
    ANALYST_NAME = "";
    sessionStorage.removeItem("soc_session_token");
    sessionStorage.removeItem("soc_username");
    updateUserDisplay();
}

function requestLogin(message = "") {
    if (loginPromise) {
        return loginPromise;
    }

    loginError.textContent = message;
    loginOverlay.hidden = false;
    document.getElementById("login-username").focus();

    loginPromise = new Promise((resolve) => {
        loginForm.onsubmit = async (event) => {
            event.preventDefault();

            const username = document
                .getElementById("login-username").value.trim();
            const password = document
                .getElementById("login-password").value;

            loginSubmit.disabled = true;
            loginError.textContent = "";

            try {
                const response = await nativeFetch(`${API_BASE}/login`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ username, password })
                });

                const data = await response.json().catch(() => ({}));

                if (!response.ok) {
                    loginError.textContent =
                        typeof data.detail === "string"
                            ? data.detail
                            : "Sign-in failed. Check your details.";
                    return;
                }

                setSession(data.token, data.username);
                loginForm.reset();
                loginOverlay.hidden = true;
                loginPromise = null;
                resolve();

            } catch (error) {
                loginError.textContent =
                    "Cannot reach the server. Is it running?";

            } finally {
                loginSubmit.disabled = false;
            }
        };
    });

    return loginPromise;
}

window.fetch = async function (resource, options = {}) {
    const requestUrl =
        typeof resource === "string"
            ? resource
            : resource.url;

    if (
        !requestUrl.startsWith(API_BASE) ||
        requestUrl === `${API_BASE}/login`
    ) {
        return nativeFetch(resource, options);
    }

    if (!sessionToken) {
        await requestLogin();
    }

    const send = () => {
        const headers = new Headers(options.headers || {});
        headers.set("Authorization", `Bearer ${sessionToken}`);
        return nativeFetch(resource, { ...options, headers });
    };

    let response = await send();

    if (response.status === 401) {
        clearSession();
        await requestLogin("Your session expired. Please sign in again.");
        response = await send();
    }

    return response;
};

if (logoutButton) {
    logoutButton.addEventListener("click", async () => {
        if (sessionToken) {
            await nativeFetch(`${API_BASE}/logout`, {
                method: "POST",
                headers: { Authorization: `Bearer ${sessionToken}` }
            }).catch(() => {});
        }

        clearSession();
        window.location.reload();
    });
}

updateUserDisplay();
let allAlerts = [];
let filteredAlerts = [];
let allCases = [];
let currentPage = 1;
let activeCaseId = null;
let selectedAlert = null;
let investigationInProgress = false;

const reportState = {
    generatedText: "",
    generatedDate: ""
};

const elements = {
    total: document.getElementById("total-alerts"),
    critical: document.getElementById("critical-alerts"),
    high: document.getElementById("high-alerts"),
    medium: document.getElementById("medium-alerts"),
    table: document.getElementById("alerts-table"),
    updated: document.getElementById("last-updated"),
    status: document.getElementById("system-status"),
    search: document.getElementById("alert-search"),
    severity: document.getElementById("severity-filter"),
    queueCount: document.getElementById("queue-count"),
    filterStatus: document.getElementById("filter-status"),
    pageInfo: document.getElementById("page-info"),
    previous: document.getElementById("previous-page"),
    next: document.getElementById("next-page"),
    refresh: document.getElementById("refresh-button"),
    date: document.getElementById("current-date")
};


// ==================================================
// SAFE HTML AND DATE HELPERS
// ==================================================

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}

function normalizeSeverity(severity) {
    return String(severity ?? "").trim().toUpperCase();
}

function formatDate(value) {
    if (!value) return "Timestamp not recorded";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return escapeHTML(value);
    }

    return date.toLocaleString("en-IN");
}

function safeJSON(value) {
    try {
        return JSON.stringify(value, null, 2);
    } catch {
        return String(value);
    }
}

function getLocalDateKey(value) {
    if (!value) return null;

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) return null;

    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");

    return `${year}-${month}-${day}`;
}

function getTodayDateKey() {
    return getLocalDateKey(new Date());
}

function getCaseStatus(caseItem) {
    return String(
        caseItem.case_status ||
        caseItem.status ||
        "open"
    ).toLowerCase();
}

function isCaseClosed(caseItem) {
    return getCaseStatus(caseItem) === "closed";
}


// ==================================================
// INITIALIZE DASHBOARD
// ==================================================

function initializeDashboard() {

    if (elements.date) {
        elements.date.textContent =
            new Date().toLocaleDateString("en-IN", {
                weekday: "long",
                day: "numeric",
                month: "long",
                year: "numeric"
            });
    }

    elements.search?.addEventListener("input", applyFilters);
    elements.severity?.addEventListener("change", applyFilters);
    elements.refresh?.addEventListener("click", refreshDashboard);

    elements.previous?.addEventListener("click", () => {
        if (currentPage > 1) {
            currentPage--;
            renderAlerts();
        }
    });

    elements.next?.addEventListener("click", () => {
        const totalPages = Math.ceil(
            filteredAlerts.length / PAGE_SIZE
        );

        if (currentPage < totalPages) {
            currentPage++;
            renderAlerts();
        }
    });

    initializeAlertInvestigation();
    initializeCasesSection();
    initializeReportsSection();
}


// ==================================================
// REFRESH DASHBOARD
// ==================================================

async function refreshDashboard() {

    if (elements.refresh) {
        elements.refresh.disabled = true;
        elements.refresh.textContent = "Loading...";
    }

    try {
        await Promise.all([
            loadAlerts(),
            loadCases()
        ]);
    } finally {
        if (elements.refresh) {
            elements.refresh.disabled = false;
            elements.refresh.textContent = "↻ Refresh";
        }
    }
}


// ==================================================
// FETCH ALERTS
// ==================================================

async function loadAlerts() {

    try {
        const response = await fetch(ALERTS_URL);

        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }

        const data = await response.json();

        if (!Array.isArray(data.alerts)) {
            throw new Error("Invalid alerts response");
        }

        allAlerts = data.alerts;

        updateStatistics(data);
        applyFilters();

        if (elements.status) {
            elements.status.textContent = "SYSTEM ONLINE";
        }

        if (elements.updated) {
            elements.updated.textContent =
                "Last updated: " + new Date().toLocaleTimeString();
        }

    } catch (error) {
        console.error("Alert API Error:", error);

        if (elements.status) {
            elements.status.textContent = "BACKEND OFFLINE";
        }

        if (elements.updated) {
            elements.updated.textContent = "Backend connection failed";
        }

        if (elements.table && allAlerts.length === 0) {
            elements.table.innerHTML = `
                <tr>
                    <td colspan="6">
                        Unable to connect to security backend.
                    </td>
                </tr>
            `;
        }
    }
}


// ==================================================
// STATISTICS
// ==================================================

function updateStatistics(data) {

    const critical = allAlerts.filter(
        alert => normalizeSeverity(alert.severity) === "CRITICAL"
    ).length;

    const high = allAlerts.filter(
        alert => normalizeSeverity(alert.severity) === "HIGH"
    ).length;

    const medium = allAlerts.filter(
        alert => normalizeSeverity(alert.severity) === "MEDIUM"
    ).length;

    if (elements.total) {
        elements.total.textContent =
            Number(data.total_alerts ?? allAlerts.length)
                .toLocaleString("en-IN");
    }

    if (elements.critical) {
        elements.critical.textContent = critical.toLocaleString("en-IN");
    }

    if (elements.high) {
        elements.high.textContent = high.toLocaleString("en-IN");
    }

    if (elements.medium) {
        elements.medium.textContent = medium.toLocaleString("en-IN");
    }
}


// ==================================================
// ALERT FILTERING
// ==================================================

function applyFilters() {

    const searchTerm = elements.search
        ? elements.search.value.trim().toLowerCase()
        : "";

    const selectedSeverity = elements.severity
        ? elements.severity.value
        : "ALL";

    filteredAlerts = allAlerts.filter(alert => {

        const severity = normalizeSeverity(alert.severity);

        if (severity !== "HIGH" && severity !== "CRITICAL") {
            return false;
        }

        if (
            selectedSeverity !== "ALL" &&
            severity !== selectedSeverity
        ) {
            return false;
        }

        const searchableText = [
            alert.threat,
            alert.username,
            alert.source_ip
        ].join(" ").toLowerCase();

        return searchableText.includes(searchTerm);
    });

    currentPage = 1;
    renderAlerts();
}


// ==================================================
// RENDER ALERT QUEUE
// ==================================================

function renderAlerts() {

    if (!elements.table) return;

    const totalAlerts = filteredAlerts.length;
    const totalPages = Math.ceil(totalAlerts / PAGE_SIZE);
    const startIndex = (currentPage - 1) * PAGE_SIZE;

    const pageAlerts = filteredAlerts.slice(
        startIndex,
        startIndex + PAGE_SIZE
    );

    if (elements.queueCount) {
        elements.queueCount.textContent =
            `${totalAlerts.toLocaleString("en-IN")} alerts`;
    }

    const highCriticalCount = allAlerts.filter(alert => {
        const severity = normalizeSeverity(alert.severity);
        return severity === "HIGH" || severity === "CRITICAL";
    }).length;

    if (elements.filterStatus) {
        elements.filterStatus.textContent =
            totalAlerts === highCriticalCount
                ? "Showing all HIGH and CRITICAL alerts"
                : "Filters applied";
    }

    if (elements.pageInfo) {
        elements.pageInfo.textContent =
            totalPages === 0
                ? "Page 0 of 0"
                : `Page ${currentPage} of ${totalPages}`;
    }

    if (elements.previous) {
        elements.previous.disabled = currentPage <= 1;
    }

    if (elements.next) {
        elements.next.disabled =
            totalPages === 0 || currentPage >= totalPages;
    }

    if (totalAlerts === 0) {
        elements.table.innerHTML = `
            <tr>
                <td colspan="6">
                    No matching HIGH or CRITICAL alerts found.
                </td>
            </tr>
        `;
        return;
    }

    elements.table.innerHTML = pageAlerts.map((alert, index) => {

        const severity = normalizeSeverity(alert.severity);
        const globalIndex = startIndex + index;

        return `
            <tr
                data-alert-index="${globalIndex}"
                tabindex="0"
                role="button"
                aria-label="View details for ${escapeHTML(alert.threat)}"
                style="cursor:pointer"
            >
                <td>
                    <span class="severity ${escapeHTML(severity)}">
                        ${escapeHTML(severity)}
                    </span>
                </td>

                <td>${escapeHTML(alert.threat)}</td>
                <td>${escapeHTML(alert.username)}</td>
                <td>${escapeHTML(alert.source_ip)}</td>
                <td>${escapeHTML(formatDate(alert.timestamp))}</td>

                <td>
                    <button
                        type="button"
                        class="view-case-button"
                        data-alert-action="view">
                        View Details →
                    </button>
                </td>
            </tr>
        `;

    }).join("");
}


// ==================================================
// ALERT DETAILS AND INVESTIGATION INITIALIZATION
// ==================================================

function initializeAlertInvestigation() {

    if (!elements.table) return;

    if (!document.getElementById("alert-details-panel")) {

        const panel = document.createElement("section");

        panel.id = "alert-details-panel";
        panel.hidden = true;

        panel.innerHTML = `
            <div class="case-detail-panel">

                <div class="case-detail-heading">
                    <div>
                        <h2>Security Alert Details</h2>
                        <p>Review the selected security event.</p>
                    </div>

                    <button id="close-alert-details" type="button">
                        Close ×
                    </button>
                </div>

                <div id="alert-details-content"></div>

                <div class="detail-block">
                    <h3>AI Investigation</h3>

                    <p id="investigation-status">
                        Review the alert before starting an investigation.
                    </p>

                    <button id="investigate-alert-button" type="button">
                        Investigate with AI →
                    </button>
                </div>

            </div>
        `;

        const tableContainer =
            elements.table.closest(".table-container") ||
            elements.table;

        tableContainer.insertAdjacentElement("afterend", panel);
    }

    elements.table.addEventListener("click", event => {

        const row = event.target.closest("tr[data-alert-index]");
        if (!row) return;

        const index = Number(row.dataset.alertIndex);
        const alert = filteredAlerts[index];

        if (alert) showAlertDetails(alert);
    });

    elements.table.addEventListener("keydown", event => {

        if (event.key !== "Enter" && event.key !== " ") return;

        const row = event.target.closest("tr[data-alert-index]");
        if (!row) return;

        event.preventDefault();

        const index = Number(row.dataset.alertIndex);
        const alert = filteredAlerts[index];

        if (alert) showAlertDetails(alert);
    });

    const panel = document.getElementById("alert-details-panel");

    panel?.addEventListener("click", event => {

        if (event.target.closest("#close-alert-details")) {
            closeAlertDetails();
        }

        if (event.target.closest("#investigate-alert-button")) {
            investigateSelectedAlert();
        }
    });
}


// ==================================================
// SHOW ALERT DETAILS
// ==================================================

function showAlertDetails(alert) {

    if (investigationInProgress) return;

    selectedAlert = alert;

    const panel = document.getElementById("alert-details-panel");
    const content = document.getElementById("alert-details-content");
    const status = document.getElementById("investigation-status");
    const button = document.getElementById("investigate-alert-button");

    if (!panel || !content || !button || !status) return;

    const severity = normalizeSeverity(alert.severity);

    content.innerHTML = `
        <div class="detail-grid">

            <div>
                <span>Threat</span>
                <strong>${escapeHTML(alert.threat || "N/A")}</strong>
            </div>

            <div>
                <span>Severity</span>
                <strong>${escapeHTML(severity || "UNKNOWN")}</strong>
            </div>

            <div>
                <span>Username</span>
                <strong>${escapeHTML(alert.username || "N/A")}</strong>
            </div>

            <div>
                <span>Source IP</span>
                <strong>${escapeHTML(alert.source_ip || "N/A")}</strong>
            </div>

            <div>
                <span>Timestamp</span>
                <strong>${escapeHTML(formatDate(alert.timestamp))}</strong>
            </div>

        </div>

        <div class="detail-block">
            <h3>Complete Alert Data</h3>
            <pre>${escapeHTML(safeJSON(alert))}</pre>
        </div>
    `;

    panel.hidden = false;
    status.textContent = "Ready for AI investigation.";

    button.disabled = false;
    button.textContent = "Investigate with AI →";

    panel.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}


// ==================================================
// CLOSE ALERT DETAILS
// ==================================================

function closeAlertDetails() {

    if (investigationInProgress) return;

    const panel = document.getElementById("alert-details-panel");

    if (panel) panel.hidden = true;

    selectedAlert = null;
}


// ==================================================
// INVESTIGATE SELECTED ALERT
// ==================================================

async function investigateSelectedAlert() {

    if (!selectedAlert || investigationInProgress) return;

    const button = document.getElementById("investigate-alert-button");
    const status = document.getElementById("investigation-status");

    if (!button || !status) return;

    investigationInProgress = true;

    button.disabled = true;
    button.textContent = "Investigating...";

    status.textContent =
        "AI agent is analysing the security event. Please wait...";

    try {

        const response = await fetch(INVESTIGATE_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                alert: selectedAlert
            })
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(
                result.detail ||
                result.message ||
                `HTTP ${response.status}`
            );
        }

        if (!result.success || !result.case) {
            throw new Error(
                "Backend did not confirm a successfully saved investigation."
            );
        }

        const caseId = result.case.case_id;

        if (!caseId) {
            throw new Error("Backend did not return a case ID.");
        }

        status.textContent =
            "Investigation completed and saved. Case ID: " + caseId;

        button.textContent = "Investigation Completed";

        await loadCases();
        await viewCase(caseId);

        document.getElementById("cases-section")
            ?.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });

    } catch (error) {

        console.error("AI Investigation Error:", error);

        status.textContent =
            "Investigation failed: " + error.message;

        button.disabled = false;
        button.textContent = "Retry Investigation";

    } finally {
        investigationInProgress = false;
    }
}


// ==================================================
// CASE MANAGEMENT INITIALIZATION
// ==================================================

function initializeCasesSection() {

    const section = document.getElementById("cases-section");
    if (!section) return;

    let container = document.getElementById("cases-container");

    if (!container) {
        container = document.createElement("div");
        container.id = "cases-container";
        section.appendChild(container);
    }

    let details = document.getElementById("case-details");

    if (!details) {
        details = document.createElement("div");
        details.id = "case-details";
        details.hidden = true;
        section.appendChild(details);
    }

    const emptyState = container.querySelector(".empty-state");

    if (emptyState) {
        emptyState.innerHTML = `
            <h3>Loading Cases...</h3>
            <p>Loading saved investigations from the backend.</p>
        `;
    }

    section.addEventListener("click", event => {

        const button = event.target.closest("[data-case-id]");

        if (button && section.contains(button)) {
            viewCase(button.dataset.caseId);
        }

        if (event.target.closest("#close-case-details")) {
            closeCaseDetails();
        }
    });

    section.addEventListener("submit", async event => {

        const form = event.target.closest("[data-analyst-action]");
        if (!form) return;

        event.preventDefault();
        await handleAnalystAction(form);
    });
}


// ==================================================
// FETCH SAVED CASES
// ==================================================

async function loadCases() {

    const container = document.getElementById("cases-container");
    if (!container) return;

    try {
        const response = await fetch(`${CASES_URL}?limit=50`);

        if (!response.ok) {
            throw new Error(`Cases API returned HTTP ${response.status}`);
        }

        const data = await response.json();

        if (!Array.isArray(data.cases)) {
            throw new Error("Invalid cases response");
        }

        allCases = data.cases;
        renderCases();

    } catch (error) {

        console.error("Cases API Error:", error);

        container.innerHTML = `
            <div class="empty-state">
                <h3>Unable to load cases</h3>
                <p>${escapeHTML(error.message)}</p>
            </div>
        `;
    }
}


// ==================================================
// RENDER CASE LIST
// ==================================================

function renderCases() {

    const container = document.getElementById("cases-container");
    if (!container) return;

    if (allCases.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <h3>No saved investigations</h3>
                <p>Investigated security alerts will appear here.</p>
            </div>
        `;
        return;
    }

    container.innerHTML = `
        <div class="case-summary">
            <div>
                <h3>${allCases.length} Saved Investigations</h3>
                <p>Cases retrieved from the existing FastAPI backend.</p>
            </div>
        </div>

        <div class="case-grid">

            ${allCases.map(caseItem => {

                const alert = caseItem.alert || {};
                const severity = normalizeSeverity(alert.severity);
                const status = getCaseStatus(caseItem);

                return `
                    <article class="case-card">

                        <div class="case-card-top">

                            <span class="severity ${escapeHTML(severity)}">
                                ${escapeHTML(severity || "UNKNOWN")}
                            </span>

                            <span class="case-status">
                                ${escapeHTML(status.toUpperCase())}
                            </span>

                        </div>

                        <h3>
                            ${escapeHTML(alert.threat || "Security Investigation")}
                        </h3>

                        <p class="case-id">
                            ${escapeHTML(caseItem.case_id)}
                        </p>

                        <div class="case-info">

                            <p><strong>Username:</strong>
                                ${escapeHTML(alert.username || "N/A")}</p>

                            <p><strong>Source IP:</strong>
                                ${escapeHTML(alert.source_ip || "N/A")}</p>

                            <p><strong>Created:</strong>
                                ${escapeHTML(formatDate(caseItem.created_at))}</p>

                            <p><strong>AI Model:</strong>
                                ${escapeHTML(caseItem.model || "N/A")}</p>

                        </div>

                        <button
                            class="view-case-button"
                            type="button"
                            data-case-id="${escapeHTML(caseItem.case_id)}">
                            View Investigation →
                        </button>

                    </article>
                `;

            }).join("")}

        </div>
    `;
}


// ==================================================
// FETCH INDIVIDUAL CASE
// ==================================================

async function viewCase(caseId) {

    const details = document.getElementById("case-details");

    if (!details) {
        console.error("Case details container is missing.");
        return;
    }

    activeCaseId = caseId;
    details.hidden = false;

    details.innerHTML = `
        <div class="case-detail-panel">
            <p>Loading investigation details...</p>
        </div>
    `;

    details.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });

    try {

        const response = await fetch(
            `${CASES_URL}/${encodeURIComponent(caseId)}`
        );

        if (!response.ok) {
            throw new Error(`Case API returned HTTP ${response.status}`);
        }

        const data = await response.json();
        const caseItem = data.case || data;

        renderCaseDetails(caseItem);

    } catch (error) {

        console.error("Case Detail Error:", error);

        details.innerHTML = `
            <div class="case-detail-panel">
                <h3>Unable to load investigation</h3>
                <p>${escapeHTML(error.message)}</p>
                <button id="close-case-details" type="button">Close</button>
            </div>
        `;
    }
}


// ==================================================
// MATCH TOOL CALLS WITH TOOL RESULTS
// ==================================================

function getInvestigationToolRecords(caseItem) {

    const toolCalls = Array.isArray(caseItem.tool_calls)
        ? caseItem.tool_calls
        : [];

    const toolResults = Array.isArray(caseItem.tool_results)
        ? caseItem.tool_results
        : [];

    const usedResults = new Set();

    return toolCalls.map((tool, index) => {

        const toolName = String(
            tool.tool_name || tool.name || ""
        ).toLowerCase();

        let resultIndex = -1;

        if (toolResults[index] && !usedResults.has(index)) {

            const candidateName = String(
                toolResults[index].tool_name ||
                toolResults[index].name ||
                ""
            ).toLowerCase();

            if (!candidateName || candidateName === toolName) {
                resultIndex = index;
            }
        }

        if (resultIndex === -1) {

            resultIndex = toolResults.findIndex((item, i) => {

                if (usedResults.has(i)) return false;

                const candidateName = String(
                    item.tool_name || item.name || ""
                ).toLowerCase();

                return candidateName === toolName;
            });
        }

        if (resultIndex === -1) {
            return { ...tool };
        }

        usedResults.add(resultIndex);

        const resultRecord = toolResults[resultIndex];

        const returnedResult =
            Object.prototype.hasOwnProperty.call(resultRecord, "result")
                ? resultRecord.result
                : resultRecord;

        return {
            ...tool,
            result: tool.result ?? returnedResult,
            executed_at:
                tool.executed_at ||
                tool.timestamp ||
                resultRecord.executed_at ||
                resultRecord.timestamp ||
                null
        };
    });
}


// ==================================================
// INVESTIGATION ACTIVITY TIMELINE
// ==================================================

function getToolTimestamp(tool) {
    return (
        tool.executed_at ||
        tool.timestamp ||
        tool.created_at ||
        null
    );
}

function renderInvestigationTimeline(caseItem, alert, toolCalls) {

    const events = [];

    if (alert.timestamp) {
        events.push({
            title: "Security Alert Generated",
            description: `${alert.threat || "Security event"} detected with ${alert.severity || "unknown"} severity.`,
            timestamp: alert.timestamp,
            type: "alert"
        });
    }

    toolCalls.forEach((tool, index) => {

        const toolName =
            tool.tool_name ||
            tool.name ||
            "Investigation Tool";

        events.push({
            title: `Tool Executed: ${toolName}`,
            description: `Investigation tool call ${index + 1} in the recorded execution trace.`,
            timestamp: getToolTimestamp(tool),
            type: "tool",
            success: tool.success
        });
    });

    if (caseItem.created_at) {
        events.push({
            title: "Investigation Record Created",
            description: `Case saved with status: ${getCaseStatus(caseItem)}.`,
            timestamp: caseItem.created_at,
            type: "case"
        });
    }

    const activity = Array.isArray(caseItem.activity_log)
        ? caseItem.activity_log
        : [];

    const activityLabels = {
        VERDICT_UPDATED: "Analyst Verdict Saved",
        AI_ASSESSMENT_OVERRIDDEN: "AI Assessment Overridden",
        COMMENT_ADDED: "Analyst Comment Added",
        CASE_CLOSED: "Incident Case Closed"
    };

    activity.forEach(item => {

        const action = String(item.action || "").toUpperCase();
        const details = item.details || {};

        let description = "";

        switch (action) {

            case "VERDICT_UPDATED":
                description =
                    `Verdict: ${details.verdict || "Not specified"}. Analyst: ${details.analyst || ANALYST_NAME}.`;
                break;

            case "AI_ASSESSMENT_OVERRIDDEN":
                description =
                    `Assessment: ${details.assessment || "Not specified"}. Reason: ${details.reason || "Not specified"}.`;
                break;

            case "COMMENT_ADDED":
                description =
                    `Comment: ${details.comment || "No comment text"}. Analyst: ${details.analyst || ANALYST_NAME}.`;
                break;

            case "CASE_CLOSED":
                description =
                    `Closing reason: ${details.closing_reason || "Not specified"}. Analyst: ${details.analyst || ANALYST_NAME}.`;
                break;

            default:
                description = safeJSON(details);
        }

        events.push({
            title: activityLabels[action] ||
                action.replaceAll("_", " ") ||
                "Analyst Activity",
            description,
            timestamp: item.timestamp || null,
            type: "analyst",
            action
        });
    });

    events.sort((a, b) => {

        const timeA = a.timestamp
            ? new Date(a.timestamp).getTime()
            : NaN;

        const timeB = b.timestamp
            ? new Date(b.timestamp).getTime()
            : NaN;

        const validA = Number.isFinite(timeA);
        const validB = Number.isFinite(timeB);

        if (!validA && !validB) return 0;
        if (!validA) return 1;
        if (!validB) return -1;

        return timeA - timeB;
    });

    if (events.length === 0) {
        return `<p>No timeline information is available in this case record.</p>`;
    }

    return `
        <div class="investigation-timeline">

            ${events.map(event => {

                let icon = "●";

                if (event.type === "alert") icon = "!";
                if (event.type === "tool") icon = "⚙";
                if (event.type === "case") icon = "✓";
                if (event.type === "analyst") icon = "👤";

                let resultStatus = "";

                if (event.type === "tool") {

                    if (event.success === true) {
                        resultStatus = `
                            <span class="timeline-result success">
                                EXECUTED SUCCESSFULLY
                            </span>
                        `;
                    } else if (event.success === false) {
                        resultStatus = `
                            <span class="timeline-result failed">
                                EXECUTION FAILED
                            </span>
                        `;
                    } else {
                        resultStatus = `
                            <span class="timeline-result">
                                STATUS NOT RECORDED
                            </span>
                        `;
                    }
                }

                const timestampText =
                    event.type === "tool" && !event.timestamp
                        ? "Execution timestamp not recorded by backend"
                        : formatDate(event.timestamp);

                return `
                    <div class="timeline-item">

                        <div class="timeline-marker ${event.type}">
                            ${icon}
                        </div>

                        <div class="timeline-content">

                            <div class="timeline-title-row">
                                <h4>${escapeHTML(event.title)}</h4>
                                ${resultStatus}
                            </div>

                            <p>${escapeHTML(event.description)}</p>

                            <span class="timeline-time">
                                ${escapeHTML(timestampText)}
                            </span>

                        </div>

                    </div>
                `;

            }).join("")}

        </div>
    `;
}


// ==================================================
// EVIDENCE VIEWER
// ==================================================

function getToolEvidence(tool) {

    const possibleFields = [
        "result",
        "output",
        "evidence",
        "data",
        "events",
        "matches",
        "response"
    ];

    for (const field of possibleFields) {

        if (
            Object.prototype.hasOwnProperty.call(tool, field) &&
            tool[field] !== undefined
        ) {
            return {
                available: true,
                field,
                value: tool[field]
            };
        }
    }

    return {
        available: false,
        field: null,
        value: null
    };
}

function renderEvidenceViewer(toolCalls) {

    if (toolCalls.length === 0) {
        return `<p>No investigation tool evidence was recorded.</p>`;
    }

    return toolCalls.map((tool, index) => {

        const toolName =
            tool.tool_name ||
            tool.name ||
            "Investigation Tool";

        const evidence = getToolEvidence(tool);
        const argumentsData = tool.arguments || tool.args || {};

        let evidenceContent;

        if (evidence.available) {

            const returnedData = evidence.value;

            const zeroMatches =
                returnedData &&
                typeof returnedData === "object" &&
                (
                    returnedData.total_matches === 0 ||
                    returnedData.returned === 0
                );

            evidenceContent = `
                <div class="evidence-content">

                    <span class="evidence-label">
                        Returned data: ${escapeHTML(evidence.field)}
                    </span>

                    ${zeroMatches ? `
                        <p class="evidence-empty">
                            No matching events found.
                            Tool execution result successfully recorded.
                        </p>
                    ` : ""}

                    <pre>${escapeHTML(safeJSON(returnedData))}</pre>

                </div>
            `;

        } else {

            evidenceContent = `
                <div class="evidence-empty">
                    <strong>Returned result not available.</strong>
                    <p>
                        Execution metadata was recorded, but no corresponding
                        result was found in the saved tool results.
                    </p>
                </div>
            `;
        }

        return `
            <details class="evidence-card">

                <summary>
                    <span>${index + 1}. ${escapeHTML(toolName)}</span>
                    <span class="evidence-expand">View Evidence +</span>
                </summary>

                <div class="evidence-body">

                    <h4>Tool Arguments</h4>
                    <pre>${escapeHTML(safeJSON(argumentsData))}</pre>

                    <h4>Execution Status</h4>
                    <p>
                        ${tool.success === true
                            ? "Successful"
                            : tool.success === false
                                ? "Failed"
                                : "Not recorded"}
                    </p>

                    <h4>Execution Timestamp</h4>
                    <p>
                        ${escapeHTML(
                            getToolTimestamp(tool)
                                ? formatDate(getToolTimestamp(tool))
                                : "Not recorded by backend"
                        )}
                    </p>

                    <h4>Evidence Returned</h4>
                    ${evidenceContent}

                    <h4>Complete Tool Record</h4>
                    <pre>${escapeHTML(safeJSON(tool))}</pre>

                </div>

            </details>
        `;

    }).join("");
}


// ==================================================
// ANALYST COMMENTS
// ==================================================

function renderAnalystComments(caseItem) {

    const review = caseItem.analyst_review || {};

    const comments = Array.isArray(review.comments)
        ? review.comments
        : [];

    if (comments.length === 0) {
        return `<p>No analyst comments have been added.</p>`;
    }

    return `
        <div class="analyst-comments">

            ${[...comments].reverse().map(item => `
                <div class="comment-card">
                    <strong>${escapeHTML(item.analyst || ANALYST_NAME)}</strong>
                    <p>${escapeHTML(item.comment || "")}</p>
                    <span class="timeline-time">
                        ${escapeHTML(formatDate(item.timestamp))}
                    </span>
                </div>
            `).join("")}

        </div>
    `;
}


// ==================================================
// ANALYST CONTROL PANEL
// ==================================================

function renderAnalystControls(caseItem) {

    const closed = isCaseClosed(caseItem);
    const review = caseItem.analyst_review || {};
    const verdict = review.verdict || "";

    if (closed) {
        return `
            <div class="detail-block">
                <h3>Analyst Workspace</h3>
                <p>This case is closed. Analyst modifications are disabled.</p>
                <p><strong>Closed by:</strong>
                    ${escapeHTML(caseItem.closed_by || "N/A")}</p>
                <p><strong>Closing reason:</strong>
                    ${escapeHTML(caseItem.closing_reason || "N/A")}</p>
                <p><strong>Closed at:</strong>
                    ${escapeHTML(formatDate(caseItem.closed_at))}</p>
            </div>
        `;
    }

    return `
        <div class="detail-block analyst-workspace">

            <h3>Analyst Workspace</h3>

            <p class="section-description">
                Record human decisions and manage this investigation.
            </p>

            <div class="analyst-action-card">
                <h4>1. Analyst Verdict</h4>

                <p>Record the analyst's classification of this incident.</p>

                <form data-analyst-action="verdict">
                    <label for="analyst-verdict">Select Verdict</label>

                    <select id="analyst-verdict" name="verdict" required>
                        <option value="">Select a verdict</option>
                        <option value="TRUE_POSITIVE"
                            ${verdict === "TRUE_POSITIVE" ? "selected" : ""}>
                            True Positive
                        </option>
                        <option value="FALSE_POSITIVE"
                            ${verdict === "FALSE_POSITIVE" ? "selected" : ""}>
                            False Positive
                        </option>
                        <option value="NEEDS_REVIEW"
                            ${verdict === "NEEDS_REVIEW" ? "selected" : ""}>
                            Needs Review
                        </option>
                    </select>

                    <button type="submit">Save Verdict</button>
                </form>

                <p><strong>Current verdict:</strong>
                    ${escapeHTML(verdict || "Not reviewed")}</p>
            </div>

            <div class="analyst-action-card">
                <h4>2. Override AI Assessment</h4>

                <p>Record a human assessment when it differs from the AI conclusion.</p>

                <form data-analyst-action="override">
                    <label for="override-assessment">Analyst Assessment</label>

                    <textarea
                        id="override-assessment"
                        name="assessment"
                        rows="3"
                        maxlength="5000"
                        placeholder="Enter your revised security assessment..."
                        required></textarea>

                    <label for="override-reason">Reason for Override</label>

                    <textarea
                        id="override-reason"
                        name="reason"
                        rows="2"
                        maxlength="2000"
                        placeholder="Explain why the AI assessment was changed..."
                        required></textarea>

                    <button type="submit">Submit AI Override</button>
                </form>

                ${review.ai_override ? `
                    <div class="comment-card">
                        <strong>Latest Analyst Override</strong>
                        <p>${escapeHTML(review.ai_override.assessment)}</p>
                        <p><strong>Reason:</strong>
                            ${escapeHTML(review.ai_override.reason)}</p>
                        <span class="timeline-time">
                            ${escapeHTML(formatDate(review.ai_override.timestamp))}
                        </span>
                    </div>
                ` : ""}
            </div>

            <div class="analyst-action-card">
                <h4>3. Add Analyst Comment</h4>

                <form data-analyst-action="comment">
                    <label for="analyst-comment">Investigation Note</label>

                    <textarea
                        id="analyst-comment"
                        name="comment"
                        rows="3"
                        maxlength="5000"
                        placeholder="Add investigation observations or findings..."
                        required></textarea>

                    <button type="submit">Add Comment</button>
                </form>

                <h4>Previous Comments</h4>
                ${renderAnalystComments(caseItem)}
            </div>

            <div class="analyst-action-card close-case-card">
                <h4>4. Close Incident Case</h4>

                <p>Closing a case prevents further analyst modifications.</p>

                <form data-analyst-action="close">
                    <label for="closing-reason">Closing Reason</label>

                    <textarea
                        id="closing-reason"
                        name="closing_reason"
                        rows="3"
                        maxlength="2000"
                        placeholder="Explain the final resolution and why this case is being closed..."
                        required></textarea>

                    <button type="submit">Close Incident Case</button>
                </form>
            </div>

        </div>
    `;
}


// ==================================================
// PROCESS ANALYST ACTIONS
// ==================================================

async function handleAnalystAction(form) {

    const action = form.dataset.analystAction;
    const caseId = activeCaseId;

    if (!caseId || !action) return;

    const submitButton = form.querySelector('button[type="submit"]');

    if (submitButton) {
        submitButton.disabled = true;
        submitButton.textContent = "Submitting...";
    }

    const formData = new FormData(form);

    let endpoint = "";
    let payload = {};

    switch (action) {

        case "verdict":
            endpoint = "verdict";
            payload = {
                verdict: formData.get("verdict"),
                analyst: ANALYST_NAME
            };
            break;

        case "override":
            endpoint = "override";
            payload = {
                assessment: formData.get("assessment"),
                reason: formData.get("reason"),
                analyst: ANALYST_NAME
            };
            break;

        case "comment":
            endpoint = "comments";
            payload = {
                comment: formData.get("comment"),
                analyst: ANALYST_NAME
            };
            break;

        case "close":
            endpoint = "close";
            payload = {
                closing_reason: formData.get("closing_reason"),
                analyst: ANALYST_NAME
            };
            break;

        default:
            if (submitButton) submitButton.disabled = false;
            return;
    }

    try {

        const response = await fetch(
            `${CASES_URL}/${encodeURIComponent(caseId)}/${endpoint}`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(payload)
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(
                result.detail ||
                result.message ||
                `HTTP ${response.status}`
            );
        }

        if (!result.success) {
            throw new Error(result.message || "Action failed.");
        }

        alert(
            action === "close"
                ? "Incident case closed successfully."
                : "Analyst action saved successfully."
        );

        form.reset();

        await loadCases();
        await viewCase(caseId);

    } catch (error) {

        console.error("Analyst Action Error:", error);
        alert(`Unable to complete analyst action:\n${error.message}`);

    } finally {

        if (submitButton && submitButton.isConnected) {
            submitButton.disabled = false;
        }
    }
}


// ==================================================
// RENDER INDIVIDUAL INVESTIGATION
// ==================================================

function renderCaseDetails(caseItem) {

    const details = document.getElementById("case-details");
    if (!details) return;

    const alert = caseItem.alert || {};
    const toolCalls = getInvestigationToolRecords(caseItem);

    const severity = normalizeSeverity(alert.severity);
    const status = getCaseStatus(caseItem);

    details.hidden = false;

    details.innerHTML = `

        <div class="case-detail-panel">

            <div class="case-detail-heading">
                <div>
                    <h2>Investigation Details</h2>
                    <p>${escapeHTML(caseItem.case_id)}</p>
                </div>
                <button id="close-case-details" type="button">
                    Close ×
                </button>
            </div>

            <div class="detail-grid">
                <div>
                    <span>Threat</span>
                    <strong>${escapeHTML(alert.threat || "N/A")}</strong>
                </div>
                <div>
                    <span>Severity</span>
                    <strong class="severity ${escapeHTML(severity)}">
                        ${escapeHTML(severity || "UNKNOWN")}
                    </strong>
                </div>
                <div>
                    <span>Username</span>
                    <strong>${escapeHTML(alert.username || "N/A")}</strong>
                </div>
                <div>
                    <span>Source IP</span>
                    <strong>${escapeHTML(alert.source_ip || "N/A")}</strong>
                </div>
                <div>
                    <span>Status</span>
                    <strong>${escapeHTML(status.toUpperCase())}</strong>
                </div>
                <div>
                    <span>AI Model</span>
                    <strong>${escapeHTML(caseItem.model || "N/A")}</strong>
                </div>
            </div>

            <div class="detail-block">
                <h3>AI Investigation Summary</h3>
                <p>${escapeHTML(
                    caseItem.investigation_summary ||
                    "No summary available."
                )}</p>
            </div>

            <div class="detail-block">
                <h3>Reasoning Summary</h3>
                <p>${escapeHTML(
                    caseItem.reasoning_summary ||
                    "No reasoning summary available."
                )}</p>
            </div>

            ${renderAnalystControls(caseItem)}

            <div class="detail-block timeline-section">
                <h3>Investigation Activity Timeline</h3>
                <p class="section-description">
                    Complete chronological record of security alerts,
                    investigation tools and analyst actions.
                </p>

                ${renderInvestigationTimeline(
                    caseItem,
                    alert,
                    toolCalls
                )}
            </div>

            <div class="detail-block evidence-section">
                <h3>Evidence Viewer (${toolCalls.length} Tool Records)</h3>
                <p class="section-description">
                    Inspect recorded tool arguments, execution status
                    and actual returned tool results.
                </p>
                <div class="evidence-list">
                    ${renderEvidenceViewer(toolCalls)}
                </div>
            </div>

            <div class="detail-block">
                <h3>Investigation Tool Calls (${toolCalls.length})</h3>

                ${
                    toolCalls.length === 0
                        ? "<p>No tool calls recorded.</p>"
                        : toolCalls.map((tool, index) => `
                            <div class="tool-card">
                                <strong>
                                    ${index + 1}. ${escapeHTML(
                                        tool.tool_name ||
                                        tool.name ||
                                        "Investigation Tool"
                                    )}
                                </strong>
                                <pre>${escapeHTML(safeJSON(tool))}</pre>
                            </div>
                        `).join("")
                }
            </div>

            <div class="detail-block">
                <h3>Investigation Metadata</h3>
                <p><strong>Created:</strong>
                    ${escapeHTML(formatDate(caseItem.created_at))}</p>
                <p><strong>Alert Timestamp:</strong>
                    ${escapeHTML(formatDate(alert.timestamp))}</p>
                <p><strong>AI Model:</strong>
                    ${escapeHTML(caseItem.model || "N/A")}</p>
                <p><strong>Case Status:</strong>
                    ${escapeHTML(status.toUpperCase())}</p>
            </div>

        </div>
    `;
}


// ==================================================
// CLOSE CASE DETAILS
// ==================================================

function closeCaseDetails() {

    const details = document.getElementById("case-details");
    if (!details) return;

    details.hidden = true;
    details.innerHTML = "";

    activeCaseId = null;
}


// ==================================================
// DAILY CLIENT REPORTS INITIALIZATION
// ==================================================

function initializeReportsSection() {

    const section = document.getElementById("reports-section");
    if (!section) return;

    // Preserve the original Reports Centre HTML in index.html.
    // Do not replace section.innerHTML here.

    const dateInput = document.getElementById("report-date");

    if (dateInput && !dateInput.value) {
        dateInput.value = getTodayDateKey();
    }

    // Prevent duplicate event listeners if initialization runs again.
    if (section.dataset.reportHandlersBound === "true") {
        return;
    }

    section.dataset.reportHandlersBound = "true";

    // Delegated events also handle the Download button,
    // which is created dynamically after report generation.
    section.addEventListener("click", event => {

        if (event.target.closest("#generate-report-button")) {
            generateDailyReport();
        }

        if (event.target.closest("#download-report-button")) {
            downloadDailyReport();
        }
    });
}


// ==================================================
// DAILY REPORT DATA PROCESSING
// ==================================================

function getThreatBreakdown(alerts) {

    const breakdown = {};

    alerts.forEach(alert => {
        const threat = alert.threat || "Unclassified Threat";
        breakdown[threat] = (breakdown[threat] || 0) + 1;
    });

    return Object.entries(breakdown)
        .sort((a, b) => b[1] - a[1]);
}

function getSeverityBreakdown(alerts) {

    const breakdown = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        OTHER: 0
    };

    alerts.forEach(alert => {

        const severity = normalizeSeverity(alert.severity);

        if (Object.prototype.hasOwnProperty.call(breakdown, severity)) {
            breakdown[severity]++;
        } else {
            breakdown.OTHER++;
        }
    });

    return breakdown;
}

function getVerdictBreakdown(cases) {

    const breakdown = {
        TRUE_POSITIVE: 0,
        FALSE_POSITIVE: 0,
        NEEDS_REVIEW: 0,
        NOT_REVIEWED: 0
    };

    cases.forEach(caseItem => {

        const verdict = String(
            caseItem.analyst_review?.verdict || ""
        ).toUpperCase();

        if (Object.prototype.hasOwnProperty.call(breakdown, verdict)) {
            breakdown[verdict]++;
        } else {
            breakdown.NOT_REVIEWED++;
        }
    });

    return breakdown;
}

function getReportRecommendations(threatBreakdown) {

    const recommendations = [];

    for (const [threat] of threatBreakdown) {

        const normalized = threat.toLowerCase();

        if (normalized.includes("failed login")) {
            recommendations.push(
                "Review authentication logs and validate repeated failed login activity."
            );
        }

        if (normalized.includes("privilege escalation")) {
            recommendations.push(
                "Review privileged account activity and verify whether elevated access was authorised."
            );
        }

        if (
            normalized.includes("powershell") ||
            normalized.includes("suspicious execution")
        ) {
            recommendations.push(
                "Review endpoint process execution records and validate suspicious command activity."
            );
        }
    }

    if (recommendations.length === 0) {
        recommendations.push(
            "Review the recorded security events and validate any activity requiring further investigation."
        );
    }

    return [...new Set(recommendations)];
}


// ==================================================
// GENERATE DAILY CLIENT REPORT
// ==================================================

function generateDailyReport() {

    const dateInput = document.getElementById("report-date");
    const status = document.getElementById("report-status");
    const output = document.getElementById("daily-report-output");

    if (!dateInput || !status || !output) return;

    const selectedDate = dateInput.value;

    if (!selectedDate) {
        status.textContent = "Please select a report date.";
        return;
    }

    const dailyAlerts = allAlerts.filter(alert =>
        getLocalDateKey(alert.timestamp) === selectedDate
    );

    const dailyCases = allCases.filter(caseItem =>
        getLocalDateKey(caseItem.created_at) === selectedDate
    );

    const severity = getSeverityBreakdown(dailyAlerts);
    const threats = getThreatBreakdown(dailyAlerts);
    const verdicts = getVerdictBreakdown(dailyCases);

    const closedCases = dailyCases.filter(isCaseClosed);
    const openCases = dailyCases.filter(caseItem => !isCaseClosed(caseItem));

    const uniqueUsers = new Set(
        dailyAlerts.map(alert => alert.username).filter(Boolean)
    );

    const uniqueIPs = new Set(
        dailyAlerts.map(alert => alert.source_ip).filter(Boolean)
    );

    const recommendations = getReportRecommendations(threats);

    const formattedDate = new Date(
        `${selectedDate}T00:00:00`
    ).toLocaleDateString("en-IN", {
        day: "numeric",
        month: "long",
        year: "numeric"
    });

    const reportLines = [
        "AGENTIC SOC TRIAGE CONSOLE",
        "DAILY SECURITY CLIENT REPORT",
        "==================================================",
        "",
        `Report Date: ${formattedDate}`,
        `Generated At: ${new Date().toLocaleString("en-IN")}`,
        `Prepared By: ${ANALYST_NAME}`,
        "",
        "1. SECURITY ALERT SUMMARY",
        "--------------------------------------------------",
        `Total Alerts: ${dailyAlerts.length}`,
        `Critical Alerts: ${severity.CRITICAL}`,
        `High Alerts: ${severity.HIGH}`,
        `Medium Alerts: ${severity.MEDIUM}`,
        `Low Alerts: ${severity.LOW}`,
        `Other Severity: ${severity.OTHER}`,
        `Unique Usernames: ${uniqueUsers.size}`,
        `Unique Source IPs: ${uniqueIPs.size}`,
        "",
        "2. THREAT BREAKDOWN",
        "--------------------------------------------------",
        ...(threats.length
            ? threats.map(([name, count]) => `${name}: ${count}`)
            : ["No alerts recorded for this date."]),
        "",
        "3. INVESTIGATION SUMMARY",
        "--------------------------------------------------",
        `Cases Created: ${dailyCases.length}`,
        `Open Cases: ${openCases.length}`,
        `Closed Cases: ${closedCases.length}`,
        "",
        "4. ANALYST VERDICTS",
        "--------------------------------------------------",
        `True Positive: ${verdicts.TRUE_POSITIVE}`,
        `False Positive: ${verdicts.FALSE_POSITIVE}`,
        `Needs Review: ${verdicts.NEEDS_REVIEW}`,
        `Not Reviewed: ${verdicts.NOT_REVIEWED}`,
        "",
        "5. CLOSED INCIDENTS",
        "--------------------------------------------------",
        ...(closedCases.length
            ? closedCases.map(caseItem =>
                [
                    `Case ID: ${caseItem.case_id || "N/A"}`,
                    `Threat: ${caseItem.alert?.threat || "N/A"}`,
                    `Closing Reason: ${caseItem.closing_reason || "Not recorded"}`,
                    `Closed By: ${caseItem.closed_by || "N/A"}`,
                    `Closed At: ${formatDate(caseItem.closed_at)}`
                ].join("\n")
            )
            : ["No closed cases recorded for this date."]),
        "",
        "6. SUGGESTED REVIEW ACTIONS",
        "--------------------------------------------------",
        ...recommendations.map((item, index) =>
            `${index + 1}. ${item}`
        ),
        "",
        "7. REPORT DATA SCOPE",
        "--------------------------------------------------",
        `Alert records currently loaded: ${allAlerts.length}`,
        `Case records currently loaded: ${allCases.length}`,
        "Cases are based on the latest records returned by the existing cases API.",
        "This report is generated in the browser from existing API data.",
        "",
        "END OF REPORT"
    ];

    reportState.generatedText = reportLines.join("\n");
    reportState.generatedDate = selectedDate;

    status.textContent =
        `Report generated for ${formattedDate}.`;

    output.innerHTML = `

        <div class="detail-block">

            <div class="case-detail-heading">
                <div>
                    <h3>Daily Security Report</h3>
                    <p>${escapeHTML(formattedDate)}</p>
                </div>

                <button
                    type="button"
                    id="download-report-button"
                    class="view-case-button">
                    Download Report ↓
                </button>
            </div>

            <div class="detail-grid">

                <div>
                    <span>Total Alerts</span>
                    <strong>${dailyAlerts.length.toLocaleString("en-IN")}</strong>
                </div>

                <div>
                    <span>Critical Alerts</span>
                    <strong>${severity.CRITICAL}</strong>
                </div>

                <div>
                    <span>High Alerts</span>
                    <strong>${severity.HIGH}</strong>
                </div>

                <div>
                    <span>Medium Alerts</span>
                    <strong>${severity.MEDIUM}</strong>
                </div>

                <div>
                    <span>Cases Created</span>
                    <strong>${dailyCases.length}</strong>
                </div>

                <div>
                    <span>Closed Cases</span>
                    <strong>${closedCases.length}</strong>
                </div>

            </div>

            <div class="detail-block">
                <h3>Threat Breakdown</h3>

                ${
                    threats.length
                        ? threats.map(([name, count]) => `
                            <p>
                                <strong>${escapeHTML(name)}:</strong>
                                ${count}
                            </p>
                        `).join("")
                        : "<p>No alerts were recorded for this date.</p>"
                }
            </div>

            <div class="detail-block">
                <h3>Investigation Summary</h3>

                <p><strong>Total cases:</strong> ${dailyCases.length}</p>
                <p><strong>Open cases:</strong> ${openCases.length}</p>
                <p><strong>Closed cases:</strong> ${closedCases.length}</p>

                <p><strong>True positives:</strong> ${verdicts.TRUE_POSITIVE}</p>
                <p><strong>False positives:</strong> ${verdicts.FALSE_POSITIVE}</p>
                <p><strong>Needs review:</strong> ${verdicts.NEEDS_REVIEW}</p>
                <p><strong>Not reviewed:</strong> ${verdicts.NOT_REVIEWED}</p>
            </div>

            <div class="detail-block">
                <h3>Suggested Review Actions</h3>

                <ul>
                    ${recommendations.map(item => `
                        <li>${escapeHTML(item)}</li>
                    `).join("")}
                </ul>
            </div>

            <div class="detail-block">
                <h3>Report Scope and Data Source</h3>

                <p>
                    This report uses ${allAlerts.length.toLocaleString("en-IN")}
                    alert records and ${allCases.length} saved case records
                    currently loaded from the existing backend.
                </p>

                <p>
                    Alert totals represent matching alert timestamps.
                    Case totals represent case creation dates.
                </p>

                <p>
                    This report is generated client-side. It does not
                    create or save a separate backend report record.
                </p>
            </div>

        </div>
    `;

    output.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}


// ==================================================
// DOWNLOAD DAILY REPORT
// ==================================================

function downloadDailyReport() {

    if (!reportState.generatedText) {
        alert("Generate a report before downloading.");
        return;
    }

    const blob = new Blob(
        [reportState.generatedText],
        { type: "text/plain;charset=utf-8" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `SOC_Daily_Report_${reportState.generatedDate}.txt`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
}


// ==================================================
// START APPLICATION
// ==================================================

initializeDashboard();

refreshDashboard();

setInterval(loadAlerts, 10000);

setInterval(loadCases, 30000);