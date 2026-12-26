// Application State
const $ = id => document.getElementById(id);
let csrfToken = null;
let currentAdmin = null;
let sessionVersion = 0;
let refreshTimer = null;
let loadingSession = null;
let cachedDevices = [];
let cachedIncidents = [];
let simulatedMailbox = false;
let registeringDevice = false;
let invitationBusy = false;

// Authentication and Permissions

function hasRole(role) {
    return Boolean(
        csrfToken && currentAdmin?.role === role
    );
}

function isCurrentSession(version) {
    return Boolean(
        csrfToken && sessionVersion === version
    );
}

// API Requests

async function fetchData(endpoint, options = {}) {
    const version = sessionVersion;
    const headers = new Headers(options.headers || {});
    if (csrfToken) {
        headers.set("X-CSRF-Token", csrfToken);
    }
    // Bound read requests so a stalled connection cannot stop polling forever.
    const signal = !options.method && typeof AbortSignal !== "undefined"
        ? AbortSignal.timeout?.(15000)
        : undefined;
    const response = await fetch(endpoint, {
        signal,
        ...options,
        credentials: "same-origin",
        redirect: "error",
        headers,
        cache: "no-store"
    });
    if (endpoint === "/auth/me" && version === sessionVersion) {
        simulatedMailbox = response.headers.get("X-DIS-Lab") === "temporary";
        $("lab-note").hidden = !simulatedMailbox;
    }
    const data = await response.json().catch(() => null);
    if (response.ok && response.status !== 204 && data === null) {
        throw new Error("Invalid or incomplete server response.");
    }
    if (version !== sessionVersion) {
        throw new Error("Session changed");
    }
    if (response.status === 401 && endpoint !== "/auth/session") {
        resetView("Session expired. Please log in again.");
        throw new Error("Unauthorized");
    }
    if (response.status === 403) {
        throw new Error("Access denied.");
    }
    if (response.status === 404) {
        throw new Error("Resource not found.");
    }
    if (!response.ok) {
        if (Array.isArray(data?.detail)) {
            throw new Error(
                data.detail.map(item => item.msg).join("; ")
            );
        }
        throw new Error(
            typeof data?.detail === "string"
                ? data.detail
                : `HTTP Error: ${response.status}`
        );
    }
    if (endpoint === "/auth/me") {
        csrfToken = response.headers.get("X-CSRF-Token");
        if (!csrfToken) throw new Error("Missing session protection.");
    }
    return data;
}

// Login

async function login(event) {
    event.preventDefault();
    const button = $("login-button");
    if (button.disabled) {
        return;
    }
    button.disabled = true;
    button.textContent = "Signing in...";
    showMessage("login-error", "");
    try {
        const formData = new URLSearchParams();
        formData.set("username", $("username").value.trim());
        formData.set("password", $("password").value);
        const result = await fetchData("/auth/session", {
            method: "POST",
            headers: {
                "X-DIS-Dashboard": "1",
                "Content-Type":
                    "application/x-www-form-urlencoded"
            },
            body: formData
        });
        if (!result?.csrf_token) {
            throw new Error("Invalid authentication response.");
        }
        csrfToken = result.csrf_token;
        await loadProfile();
    } catch (error) {
        resetView(error.message);
    } finally {
        button.disabled = false;
        button.textContent = "Login";
    }
}

async function loadProfile() {
    const admin = await fetchData("/auth/me");
    const validOperator =
        admin?.role === "platform_operator" &&
        admin.company_id === null;
    const validCompanyAdmin =
        admin?.role === "company_admin" &&
        Number.isInteger(admin.company_id);
    if (
        admin?.is_active !== true ||
        (!validOperator && !validCompanyAdmin)
    ) {
        throw new Error("Unsupported account permissions.");
    }
    currentAdmin = admin;
    $("password").value = "";
    showDashboard();
}

// Role-Based Dashboard

function showDashboard() {
    $("login-container").hidden = true;
    $("admin-bar").hidden = false;
    if (hasRole("platform_operator")) {
        $("dashboard").hidden = true;
        $("operator-dashboard").hidden = false;
        $("admin-name").textContent =
            `Platform Operator: ${currentAdmin.username}`;
        refreshInvitations();
    } else if (hasRole("company_admin")) {
        $("operator-dashboard").hidden = true;
        $("dashboard").hidden = false;
        $("admin-name").textContent =
            `Company Admin: ${currentAdmin.username} | ` +
            `${currentAdmin.company_name || "Company"}`;
        loadDashboard();
    } else {
        resetView("Access denied.");
    }
}

// Logout

function resetView(message = "") {
    csrfToken = null;
    currentAdmin = null;
    sessionVersion++;
    clearTimeout(refreshTimer);
    refreshTimer = null;
    loadingSession = null;
    cachedDevices = [];
    cachedIncidents = [];
    simulatedMailbox = false;
    $("lab-note").hidden = true;
    registeringDevice = false;
    invitationBusy = false;
    $("dashboard").hidden = true;
    $("operator-dashboard").hidden = true;
    $("admin-bar").hidden = true;
    $("login-container").hidden = false;
    $("admin-name").textContent = "";
    $("login-form").reset();
    $("device-form").reset();
    $("invitation-form").reset();
    $("device-form-container").hidden = true;
    $("device-search").value = "";
    $("device-status-filter").value = "All";
    setDeviceBusy(false);
    setInvitationBusy(false);
    showMessage("device-message", "");
    showMessage("invitation-message", "");
    $("devices").replaceChildren();
    $("invitation-list").replaceChildren();
    resetSection("overview", "System Overview");
    resetSection("metrics", "Communication Metrics");
    resetSection("incidents", "Security Incidents");
    resetSection("detection-results", "Detection Results");
    closeIncidentDetails();
    showMessage("login-error", message);
}

// General UI Helpers

function showMessage(id, message, type = "") {
    const element = $(id);
    element.textContent = message;
    element.className = type;
    element.hidden = !message;
}

function resetSection(id, title) {
    const section = $(id);
    const heading = document.createElement("h2");
    heading.textContent = title;
    section.replaceChildren(heading);
    return section;
}

function showSectionError(id, title) {
    const section = resetSection(id, title);
    const message = document.createElement("p");
    message.className = "high";
    message.textContent = "Unable to load data";
    section.appendChild(message);
}

function statusLabel(value) {
    const label = document.createElement("span");
    label.textContent = value ?? "Unknown";
    const colors = {
        Normal: "normal",
        Alert: "alert",
        Quarantined: "quarantined",
        Pending: "alert",
        Ready: "normal",
        Success: "normal",
        Verified: "normal",
        Failed: "critical",
        Sent: "normal",
        Active: "normal",
        Expired: "alert",
        Revoked: "critical",
        LOW: "low",
        MEDIUM: "medium",
        HIGH: "high",
        CRITICAL: "critical"
    };
    label.className = colors[value] || "";
    return label;
}

function renderTable(container, headers, rows, emptyMessage) {
    const wrapper = document.createElement("div");
    wrapper.className = "table-wrapper";
    const table = document.createElement("table");
    const heading = table.createTHead().insertRow();
    headers.forEach(title => {
        const th = document.createElement("th");
        th.textContent = title;
        heading.appendChild(th);
    });
    const tbody = table.createTBody();
    if (rows.length === 0) {
        const cell = tbody.insertRow().insertCell();
        cell.colSpan = headers.length;
        cell.textContent = emptyMessage;
    } else {
        rows.forEach(values => {
            const row = tbody.insertRow();
            values.forEach(value => {
                const cell = row.insertCell();
                if (value instanceof Node) {
                    cell.appendChild(value);
                } else {
                    cell.textContent = value ?? "—";
                }
            });
        });
    }
    wrapper.appendChild(table);
    container.appendChild(wrapper);
}

// Platform Operator: Invitations

function setInvitationBusy(busy) {
    invitationBusy = busy;
    document.querySelectorAll(
        "#invitation-form input, " +
        "#invitation-form button, " +
        "#refresh-invitations, " +
        "#invitation-list button"
    ).forEach(element => {
        element.disabled = busy;
    });
}

function renderInvitations(invitations) {
    const container = $("invitation-list");
    container.replaceChildren();
    const rows = invitations.map(invitation => {
        let action = "—";
        if (
            invitation.status === "Pending" ||
            invitation.status === "Expired"
        ) {
            const button = document.createElement("button");
            button.type = "button";
            button.textContent = "Resend";
            button.disabled = invitationBusy;
            button.addEventListener("click", () => {
                resendInvitation(invitation.invitation_id);
            });
            action = button;
        }
        return [
            invitation.invitation_id,
            invitation.company_id,
            invitation.company_name,
            invitation.admin_email,
            statusLabel(invitation.status),
            statusLabel(simulatedMailbox && invitation.delivery_status === "Sent" ? "Simulated" : invitation.delivery_status),
            action
        ];
    });
    renderTable(
        container,
        [
            "Invitation ID",
            "Company ID",
            "Company",
            "Admin Email",
            "Account Status",
            "Delivery Status",
            "Actions"
        ],
        rows,
        "No company invitations"
    );
}

async function readInvitations(version) {
    const invitations = await fetchData("/companies/invitations");
    if (isCurrentSession(version)) {
        renderInvitations(invitations);
    }
}

async function runInvitationWork(operation) {
    if (
        !hasRole("platform_operator") ||
        invitationBusy
    ) {
        return;
    }
    const version = sessionVersion;
    setInvitationBusy(true);
    try {
        await operation(version);
    } catch (error) {
        if (isCurrentSession(version)) {
            showMessage(
                "invitation-message",
                `${error.message} Refresh the invitation list before retrying.`,
                "high"
            );
        }
    } finally {
        if (isCurrentSession(version)) {
            setInvitationBusy(false);
        }
    }
}

function refreshInvitations() {
    return runInvitationWork(async version => {
        showMessage("invitation-message", "");
        await readInvitations(version);
    });
}

function showInvitationResult(invitation) {
    let message;
    if (invitation.delivery_status === "Sent") {
        message = simulatedMailbox
            ? "Lab only. The activation link is in the launcher window. No email was sent."
            : "Invitation email accepted by the mail server.";
    } else if (invitation.delivery_status === "Failed") {
        message =
            "Invitation saved, but email delivery failed. " +
            "Use Resend after checking the email configuration.";
    } else {
        message = "Invitation saved. Email delivery is pending.";
    }
    showMessage(
        "invitation-message",
        message,
        invitation.delivery_status === "Sent"
            ? "normal"
            : "alert"
    );
}

function createInvitation(event) {
    event.preventDefault();
    const companyName = $("company-name").value.trim();
    const adminEmail = $("admin-email").value.trim();
    if (!companyName || !adminEmail) {
        return;
    }
    return runInvitationWork(async version => {
        showMessage(
            "invitation-message",
            "Creating invitation..."
        );
        const invitation = await fetchData(
            "/companies/invitations",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    company_name: companyName,
                    admin_email: adminEmail
                })
            }
        );
        if (!isCurrentSession(version)) {
            return;
        }
        $("invitation-form").reset();
        showInvitationResult(invitation);
        await readInvitations(version);
    });
}

function resendInvitation(invitationId) {
    if (
        !hasRole("platform_operator") ||
        invitationBusy
    ) {
        return;
    }
    if (!confirm(
        "Resending will invalidate the previous activation link. Continue?"
    )) {
        return;
    }
    return runInvitationWork(async version => {
        showMessage("invitation-message", "Resending invitation...");
        const invitation = await fetchData(
            `/companies/invitations/${invitationId}/resend`,
            {
                method: "POST"
            }
        );
        if (!isCurrentSession(version)) {
            return;
        }
        showInvitationResult(invitation);
        await readInvitations(version);
    });
}

// Company Admin: Statistics

function renderStats(container, cards) {
    const grid = document.createElement("div");
    grid.className = "stats-grid";
    cards.forEach(([title, value, type = ""]) => {
        const card = document.createElement("div");
        card.className = `stat-card ${type}`;
        const heading = document.createElement("h3");
        heading.textContent = title;
        const number = document.createElement("span");
        number.textContent = value;
        card.append(heading, number);
        grid.appendChild(card);
    });
    container.appendChild(grid);
}

function renderOverview(devices, incidents) {
    const section = resetSection("overview", "System Overview");
    const connection = document.createElement("p");
    connection.className = "normal";
    connection.textContent = "Connected to Backend";
    section.appendChild(connection);
    renderStats(section, [
        ["Total Devices", devices.length],
        [
            "Normal Devices",
            devices.filter(d => d.security_status === "Normal").length,
            "normal"
        ],
        [
            "Alert Devices",
            devices.filter(d => d.security_status === "Alert").length,
            "alert"
        ],
        [
            "Quarantined Devices",
            devices.filter(d => d.security_status === "Quarantined").length,
            "quarantined"
        ],
        ["Total Incidents", incidents.length],
        [
            "Open Incidents",
            incidents.filter(i => i.incident_status === "Open").length,
            "incident-open"
        ],
        [
            "Contained Incidents",
            incidents.filter(i => i.incident_status === "Contained").length,
            "incident-contained"
        ],
        [
            "Resolved Incidents",
            incidents.filter(i => i.incident_status === "Resolved").length,
            "incident-resolved"
        ]
    ]);
    const lastUpdate = document.createElement("p");
    lastUpdate.className = "last-update";
    lastUpdate.textContent =
        `Last successful update: ${new Date().toLocaleTimeString("en-GB")}`;
    section.appendChild(lastUpdate);
}

// Device Registration

function setDeviceBusy(busy) {
    registeringDevice = busy;
    $("register-device-button").disabled = busy;
    $("cancel-device-button").disabled = busy;
    $("add-device-button").disabled = busy;
    $("register-device-button").textContent =
        busy ? "Registering..." : "Register Device";
}

function openDeviceForm() {
    if (
        !hasRole("company_admin") ||
        registeringDevice
    ) {
        return;
    }
    showMessage("device-message", "");
    $("device-form-container").hidden = false;
    $("device-name").focus();
}

function closeDeviceForm() {
    if (registeringDevice) {
        return;
    }
    $("device-form").reset();
    $("device-form-container").hidden = true;
}

async function registerDevice(event) {
    event.preventDefault();
    if (
        !hasRole("company_admin") ||
        registeringDevice
    ) {
        return;
    }
    const version = sessionVersion;
    const deviceName = $("device-name").value.trim();
    const deviceType = $("device-type").value;
    const allowedTypes = [
        "temperature",
        "humidity",
        "motion",
        "door_lock",
        "camera"
    ];
    if (!deviceName || !allowedTypes.includes(deviceType)) {
        showMessage(
            "device-message",
            "Please enter a valid device name and type.",
            "high"
        );
        return;
    }
    setDeviceBusy(true);
    showMessage("device-message", "");
    try {
        const device = await fetchData("/devices", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                device_name: deviceName,
                device_type: deviceType
            })
        });
        if (!isCurrentSession(version)) {
            return;
        }
        $("device-form").reset();
        $("device-form-container").hidden = true;
        $("device-search").value = "";
        $("device-status-filter").value = "All";
        showMessage(
            "device-message",
            `Device registered: ${device.external_device_id || "—"}. ` +
            "See Provisioning Status for current state.",
            "normal"
        );
        loadDashboard();
    } catch (error) {
        if (isCurrentSession(version)) {
            showMessage(
                "device-message",
                error.message,
                "high"
            );
        }
    } finally {
        if (isCurrentSession(version)) {
            setDeviceBusy(false);
        }
    }
}

// Device Search and Table

function getFilteredDevices() {
    const search = $("device-search").value.trim().toLowerCase();
    const status = $("device-status-filter").value;
    return cachedDevices.filter(device => {
        const name = device.device_name.toLowerCase();
        const externalId =
            (device.external_device_id || "").toLowerCase();
        return (
            (
                name.includes(search) ||
                externalId.includes(search)
            ) &&
            (
                status === "All" ||
                device.security_status === status
            )
        );
    });
}

function updateDeviceTable() {
    if (!hasRole("company_admin")) {
        return;
    }
    const container = $("devices");
    container.replaceChildren();
    const devices = getFilteredDevices();
    renderTable(
        container,
        [
            "Internal ID",
            "External ID",
            "Device Name",
            "Type",
            "Security Status",
            "Provisioning Status"
        ],
        devices.map(device => [
            device.device_id,
            device.external_device_id || "Not assigned",
            device.device_name,
            device.device_type,
            statusLabel(device.security_status),
            statusLabel(device.provisioning_status)
        ]),
        cachedDevices.length === 0
            ? "No devices registered"
            : "No matching devices found"
    );
}

// Security Incidents
let selectedIncidentId = null;
let incidentDetailRequest = 0;

function renderIncidents(incidents, devices) {
    const section = resetSection(
        "incidents",
        "Security Incidents"
    );
    const openAlerts = incidents.filter(incident =>
        incident.incident_status === "Open" &&
        ["MEDIUM", "HIGH", "CRITICAL"].includes(
            incident.severity
        )
    );
    const criticalAlerts = openAlerts.filter(
        incident => incident.severity === "CRITICAL"
    );
    if (openAlerts.length > 0) {
        const alert = document.createElement("p");
        alert.className = criticalAlerts.length
            ? "critical"
            : "alert";
        alert.textContent = criticalAlerts.length
            ? `Urgent: ${criticalAlerts.length} open critical incident(s)`
            : `${openAlerts.length} open security alert(s)`;
        section.appendChild(alert);
    }
    const rows = incidents.map(incident => {
        const device = devices.find(
            item => item.device_id === incident.device_id
        );
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = "View Details";
        button.addEventListener("click", () => {
            openIncidentDetails(incident.incident_id);
        });
        return [
            incident.incident_id,
            device?.device_name || incident.device_id,
            incident.summary || "No summary",
            statusLabel(incident.severity),
            incident.incident_status,
            button
        ];
    });
    renderTable(
        section,
        [
            "Incident ID",
            "Device",
            "Incident",
            "Severity",
            "Status",
            "Actions"
        ],
        rows,
        "No security incidents recorded"
    );
}

// Open Incident Details

function openIncidentDetails(incidentId) {
    if (!hasRole("company_admin")) {
        return;
    }
    selectedIncidentId = incidentId;
    $("incident-details").hidden = false;
    $("incident-detail-content").textContent =
        "Loading incident details...";
    showMessage("incident-detail-message", "");
    $("incident-details").scrollIntoView({
        behavior: "smooth"
    });
    loadIncidentDetails();
}

// Close Incident Details

function closeIncidentDetails() {
    selectedIncidentId = null;
    incidentDetailRequest++;
    $("incident-details").hidden = true;
    $("incident-detail-content").replaceChildren();
    showMessage("incident-detail-message", "");
}

// Load Incident Details

async function loadIncidentDetails() {
    if (
        !hasRole("company_admin") ||
        selectedIncidentId === null
    ) {
        return;
    }
    const version = sessionVersion;
    const incidentId = selectedIncidentId;
    const request = ++incidentDetailRequest;
    try {
        const [incident, events, actions] = await Promise.all([
            fetchData(`/incidents/${incidentId}`),
            fetchData(
                `/incidents/${incidentId}/detection-events`
            ),
            fetchData(
                `/incidents/${incidentId}/response-actions`
            )
        ]);
        if (
            !isCurrentSession(version) ||
            selectedIncidentId !== incidentId ||
            request !== incidentDetailRequest
        ) {
            return;
        }
        redrawSection("incident-detail-content", () => {
            renderIncidentDetails(incident, events, actions);
        });
    } catch (error) {
        if (
            isCurrentSession(version) &&
            selectedIncidentId === incidentId &&
            request === incidentDetailRequest
        ) {
            $("incident-detail-content").textContent =
                `Unable to load incident: ${error.message}`;
        }
    }
}

// Render Incident Details

function renderIncidentDetails(incident, events, actions) {
    const container = $("incident-detail-content");
    container.replaceChildren();
    const device = cachedDevices.find(
        item => item.device_id === incident.device_id
    );
    const info = document.createElement("p");
    info.textContent =
        `Incident #${incident.incident_id} | ` +
        `Device: ${device?.device_name || incident.device_id} | ` +
        `Severity: ${incident.severity} | ` +
        `Status: ${incident.incident_status}`;
    container.appendChild(info);
    const summary = document.createElement("p");
    summary.textContent =
        incident.summary || "No summary";
    container.appendChild(summary);
    if (incident.legacy_severity) {
        const legacy = document.createElement("p");
        legacy.className = "muted";
        legacy.textContent =
            `Legacy severity: ${incident.legacy_severity}`;
        container.appendChild(legacy);
    }
    renderResponseControls(
        container,
        incident,
        device,
        actions
    );

    // Detection Events
    const eventHeading = document.createElement("h3");
    eventHeading.textContent = "Detection Events";
    container.appendChild(eventHeading);
    renderTable(
        container,
        [
            "Event ID",
            "Detection Type",
            "Anomaly Score",
            "Detected At (UTC)",
            "Evidence"
        ],
        events.map(event => {
            const evidence = document.createElement("pre");
            evidence.dataset.scrollKey = "event-" + event.event_id;
            try {
                evidence.textContent = JSON.stringify(
                    JSON.parse(event.evidence),
                    null,
                    2
                );
            } catch {
                evidence.textContent =
                    event.evidence || "No evidence";
            }
            return [
                event.event_id,
                event.detection_type,
                event.anomaly_score ?? "—",
                event.detected_at,
                evidence
            ];
        }),
        "No detection events"
    );

    // Response Actions
    const actionHeading = document.createElement("h3");
    actionHeading.textContent = "Response Actions";
    container.appendChild(actionHeading);
    renderTable(
        container,
        [
            "Action ID",
            "Action Type",
            "Execution Status",
            "Verification Status",
            "Created At (UTC)",
            "Details",
            "Approval"
        ],
        actions.map(action => [
            action.action_id,
            action.action_type,
            statusLabel(action.action_status),
            statusLabel(action.verification_status),
            action.created_at,
            action.details ?? "—",
            createApprovalButton(
                action.action_id,
                incident.incident_id
            )
        ]),
        "No response actions recorded"
    );
}

function createApprovalButton(actionId, incidentId) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "View Approval";
    button.addEventListener("click", async () => {
        const version = sessionVersion;
        if (selectedIncidentId !== incidentId) {
            return;
        }
        button.disabled = true;
        try {
            const approval = await fetchData(
                `/response-actions/${actionId}/approval`
            );
            if (
                !isCurrentSession(version) ||
                selectedIncidentId !== incidentId
            ) {
                return;
            }
            if (
                approval.action_id !== actionId ||
                approval.incident_id !== incidentId ||
                approval.approved !== true
            ) {
                throw new Error("Approval record unavailable.");
            }
            window.alert(
                `Action ID: ${actionId}\n` +
                `Action Type: ${approval.action_type}\n` +
                `Approved By: ${approval.username ?? approval.approved_by}\n` +
                `Approved At (UTC): ${approval.approved_at}`
            );
        } catch (error) {
            if (
                isCurrentSession(version) &&
                selectedIncidentId === incidentId
            ) {
                window.alert(
                    "Unable to load approval: " + error.message
                );
            }
        } finally {
            button.disabled = false;
        }
    });
    return button;
}

// Quarantine and Recovery Approval
let responseRequestSession = null;

function renderResponseControls(
    container,
    incident,
    device,
    actions
) {
    const controls = document.createElement("div");
    controls.className = "form-actions";
    const pendingAction = actions.some(action =>
        action.action_status === "Pending" ||
        (
            action.action_status === "Success" &&
            action.verification_status === "Pending"
        )
    );
    const verifiedQuarantine = actions.some(action =>
        action.action_type === "Quarantine" &&
        action.action_status === "Success" &&
        action.verification_status === "Verified"
    );
    const blockedRecovery = incident.incident_status === "Contained" &&
        cachedIncidents.some(other =>
            other.device_id === incident.device_id &&
            other.incident_id !== incident.incident_id &&
            other.incident_status !== "Resolved" &&
            ["HIGH", "CRITICAL"].includes(other.severity)
        );
    if (pendingAction) {
        const message = document.createElement("p");
        message.className = "alert";
        message.textContent =
            "Waiting for controller execution or verification.";
        controls.appendChild(message);
    } else if (blockedRecovery) {
        const message = document.createElement("p");
        message.className = "alert";
        message.textContent = "Recovery is blocked by another unresolved HIGH or CRITICAL incident on this device.";
        controls.appendChild(message);
    } else if (device?.provisioning_status !== "Ready") {
        const message = document.createElement("p");
        message.className = "alert";
        message.textContent = "Device is not ready.";
        controls.appendChild(message);
    } else {
        let actionType = null;
        if (
            incident.incident_status === "Open" &&
            ["HIGH", "CRITICAL"].includes(incident.severity) &&
            device.security_status !== "Quarantined"
        ) {
            actionType = "quarantine";
        } else if (
            incident.incident_status === "Contained" &&
            device.security_status === "Quarantined" &&
            verifiedQuarantine
        ) {
            actionType = "recovery";
        }
        if (actionType) {
            const button = document.createElement("button");
            button.type = "button";
            button.dataset.responseAction = actionType;
            button.textContent =
                actionType === "quarantine"
                    ? "Approve Quarantine"
                    : "Approve Recovery";
            button.className =
                actionType === "quarantine"
                    ? "quarantine-button"
                    : "recovery-button";
            button.disabled =
                responseRequestSession === sessionVersion;
            button.addEventListener("click", () => {
                requestIncidentAction(
                    incident.incident_id,
                    actionType,
                    device.device_name
                );
            });
            controls.appendChild(button);
        }
    }
    container.appendChild(controls);
}

// Submit Admin Approval

async function requestIncidentAction(
    incidentId,
    actionType,
    deviceName
) {
    if (
        !hasRole("company_admin") ||
        selectedIncidentId !== incidentId ||
        responseRequestSession === sessionVersion ||
        !["quarantine", "recovery"].includes(actionType)
    ) {
        return;
    }
    const actionName = actionType === "quarantine"
        ? "Quarantine"
        : "Recovery";
    if (!confirm(
        `Approve ${actionName} for ${deviceName}?`
    )) {
        return;
    }
    const version = sessionVersion;
    responseRequestSession = version;
    document.querySelectorAll(
        "[data-response-action]"
    ).forEach(button => {
        button.disabled = true;
    });
    showMessage(
        "incident-detail-message",
        "Submitting admin approval..."
    );
    try {
        const action = await fetchData(
            `/incidents/${incidentId}/${actionType}`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    approved: true
                })
            }
        );
        if (
            !isCurrentSession(version) ||
            selectedIncidentId !== incidentId
        ) {
            return;
        }
        showMessage(
            "incident-detail-message",
            `Request #${action.action_id} approved. ` +
            "See Response Actions for current execution and verification status.",
            "alert"
        );
    } catch (error) {
        if (
            isCurrentSession(version) &&
            selectedIncidentId === incidentId
        ) {
            showMessage(
                "incident-detail-message",
                `${error.message} Check the action history before retrying.`,
                "critical"
            );
        }
    } finally {
        if (isCurrentSession(version)) {
            responseRequestSession = null;
            await loadIncidentDetails();
            if (isCurrentSession(version)) {
                loadDashboard();
            }
        }
    }
}

// Communication Metrics

async function loadMetrics(devices, version) {
    const observations = await Promise.all(
        devices.map(device =>
            fetchData(`/devices/${device.device_id}/observations`)
        )
    );
    if (!isCurrentSession(version)) {
        return;
    }
    const allObservations = observations.flat();
    const totalMessages = allObservations.reduce(
        (sum, item) => sum + item.message_count,
        0
    );
    const section = resetSection("metrics", "Communication Metrics");
    renderStats(section, [
        ["Total Recorded Messages", totalMessages],
        ["Total Observations", allObservations.length],
        [
            "API Connection Status",
            "Connected",
            "normal connection-card"
        ]
    ]);
}

// Detection Results

async function loadDetectionResults(devices, version) {
    if (!hasRole("company_admin")) {
        return;
    }
    const results = await fetchData(
        "/detection-results?limit=100"
    );
    if (!isCurrentSession(version)) {
        return;
    }
    redrawSection("detection-results", () => renderDetectionResults(devices, results));
}

function renderDetectionResults(devices, results) {
    const expandedResults = new Set(
        Array.from(
            $("detection-results")
                .querySelectorAll("details[open]"),
            item => item.dataset.resultId
        )
    );
    const section = resetSection(
        "detection-results",
        "Detection Results"
    );
    const description = document.createElement("p");
    description.className = "muted";
    description.textContent = "Latest 100 detection results";
    section.appendChild(description);
    const rows = results.map(result => {
        const device = devices.find(
            d => d.device_id === result.device_id
        );
        const details = document.createElement("details");
        details.dataset.resultId = String(result.result_id);
        details.open = expandedResults.has(
            String(result.result_id)
        );
        const summary = document.createElement("summary");
        summary.textContent = "View details";
        const payload = document.createElement("pre");
        payload.dataset.scrollKey = "result-" + result.result_id;
        payload.textContent = JSON.stringify(
            result.payload,
            null,
            2
        );
        details.append(summary, payload);
        const threat = statusLabel(
            result.threat_detected ? "Alert" : "Normal"
        );
        threat.textContent =
            result.threat_detected ? "Yes" : "No";
        return [
            result.result_id,
            device?.device_name || result.device_id,
            result.external_device_id,
            result.window_start,
            result.window_end,
            threat,
            result.detection_method,
            result.risk_score,
            statusLabel(result.risk_level),
            result.incident_id ?? "—",
            details
        ];
    });
    renderTable(
        section,
        [
            "Result ID",
            "Device",
            "External ID",
            "Window Start (UTC)",
            "Window End (UTC)",
            "Threat Detected",
            "Detection Method",
            "Risk Score",
            "Risk Level",
            "Incident ID",
            "Details"
        ],
        rows,
        "No detection results recorded"
    );
}

// Dashboard Refresh

// Snapshot immediately before each synchronous redraw, never before a network wait.
function redrawSection(id, draw) {
    const root = $(id);
    const positions = new Map();
    function visit(callback) {
        root.querySelectorAll(".table-wrapper").forEach((table, index) => {
            callback(table, "table-" + index);
        });
        root.querySelectorAll("pre[data-scroll-key]").forEach(pre => {
            callback(pre, pre.dataset.scrollKey);
        });
    }
    visit((element, key) => {
        positions.set(key, [element.scrollLeft, element.scrollTop]);
    });
    const anchor = document.elementFromPoint(20, 100)?.closest("section");
    const before = anchor?.getBoundingClientRect().top;
    draw();
    visit((element, key) => {
        const saved = positions.get(key);
        if (!saved) return;
        element.scrollLeft = saved[0];
        element.scrollTop = saved[1];
    });
    if (anchor?.isConnected) {
        const shift = anchor.getBoundingClientRect().top - before;
        if (shift) window.scrollBy({ top: shift, behavior: "instant" });
    }
}

async function loadDashboard() {
    if (!hasRole("company_admin")) {
        return;
    }
    const version = sessionVersion;
    if (loadingSession === version) {
        return;
    }
    loadingSession = version;
    clearTimeout(refreshTimer);
    refreshTimer = null;
    try {
        const [devices, incidents] = await Promise.all([
            fetchData("/devices"),
            fetchData("/incidents")
        ]);
        if (!isCurrentSession(version)) {
            return;
        }
        cachedDevices = devices;
        cachedIncidents = incidents;
        renderOverview(devices, incidents);
        redrawSection("devices", updateDeviceTable);
        redrawSection("incidents", () => renderIncidents(incidents, devices));
        await loadIncidentDetails();
        if (!isCurrentSession(version)) {
            return;
        }
        try {
            await loadDetectionResults(devices, version);
        } catch (error) {
            if (isCurrentSession(version)) {
                showSectionError(
                    "detection-results",
                    "Detection Results"
                );
            }
        }
        if (!isCurrentSession(version)) {
            return;
        }
        try {
            await loadMetrics(devices, version);
        } catch (error) {
            if (isCurrentSession(version)) {
                showSectionError(
                    "metrics",
                    "Communication Metrics"
                );
            }
        }
    } catch (error) {
        if (!isCurrentSession(version)) {
            return;
        }
        cachedDevices = [];
        cachedIncidents = [];
        closeIncidentDetails();
        showSectionError("overview", "System Overview");
        showSectionError("incidents", "Security Incidents");
        showSectionError("detection-results", "Detection Results");
        showSectionError("metrics", "Communication Metrics");
        $("devices").textContent = "Unable to load devices";
    } finally {
        if (isCurrentSession(version)) {
            loadingSession = null;
            refreshTimer = setTimeout(loadDashboard, 5000);
        }
    }
}

// Event Listeners
$("close-incident-details").addEventListener(
    "click",
    closeIncidentDetails
);
$("login-form").addEventListener("submit", login);
$("logout-button").addEventListener("click", signOut);
$("invitation-form").addEventListener("submit", createInvitation);
$("refresh-invitations").addEventListener("click", refreshInvitations);
$("add-device-button").addEventListener("click", openDeviceForm);
$("cancel-device-button").addEventListener("click", closeDeviceForm);
$("device-form").addEventListener("submit", registerDevice);
$("device-search").addEventListener("input", updateDeviceTable);
$("device-status-filter").addEventListener("change", updateDeviceTable);

async function signOut() {
    const button = $("logout-button");
    button.disabled = true;
    try {
        await fetchData("/auth/logout", {method: "POST"});
        resetView();
    } catch (error) {
        if (currentAdmin) {
            window.alert("Logout not confirmed. Check your connection and try again.");
        }
    } finally {
        button.disabled = false;
    }
}

async function restoreSession() {
    resetView();
    $("login-container").hidden = true;
    try {
        await loadProfile();
    } catch (error) {
        resetView(error.message === "Unauthorized" ? "" : "Unable to restore session. Reload to retry.");
    }
}

window.addEventListener("pageshow", event => {
    if (event.persisted) restoreSession();
});
restoreSession();
