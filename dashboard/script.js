
// Authentication and Dashboard State

let accessToken = null;
let refreshTimer = null;
let sessionVersion = 0;
let loadingSession = null;

let cachedDevices = [];
let registeringDevice = false;
let selectedDeviceId = null;
let assigningExternalId = false;

// API Requests

async function fetchData(endpoint, options = {}) {
    const currentSession = sessionVersion;
    const headers = new Headers(options.headers || {});

    if (accessToken) {
        headers.set("Authorization", `Bearer ${accessToken}`);
    }

    const response = await fetch(endpoint, {
        ...options,
        headers,
        cache: "no-store"
    });

    if (currentSession !== sessionVersion) {
        throw new Error("Session changed");
    }

    if (response.status === 401 && endpoint !== "/auth/login") {
        logout("Session expired. Please log in again.");
        throw new Error("Unauthorized");
    }

    if (!response.ok) {
        const data = await response.json().catch(() => ({}));

        if (Array.isArray(data.detail)) {
            throw new Error(
                data.detail.map(item => item.msg).join("; ")
            );
        }

        throw new Error(
            typeof data.detail === "string"
                ? data.detail
                : `HTTP Error: ${response.status}`
        );
    }

    return response.json();
}


// Admin Login

async function login(event) {
    event.preventDefault();

    const username = document.getElementById("username");
    const password = document.getElementById("password");
    const loginButton = document.getElementById("login-button");
    const loginError = document.getElementById("login-error");

    loginError.hidden = true;
    loginButton.disabled = true;
    loginButton.textContent = "Signing in...";

    try {
        const formData = new URLSearchParams();

        formData.set("username", username.value.trim());
        formData.set("password", password.value);

        const data = await fetchData("/auth/login", {
            method: "POST",
            headers: {
                "Content-Type": "application/x-www-form-urlencoded"
            },
            body: formData
        });

        accessToken = data.access_token;

        const admin = await fetchData("/auth/me");

        document.getElementById("admin-name").textContent =
            `Admin: ${admin.username}`;

        password.value = "";

        showDashboard();
        loadDashboard();

    } catch (error) {
        logout(error.message);

    } finally {
        loginButton.disabled = false;
        loginButton.textContent = "Login";
    }
}


// Show Dashboard

function showDashboard() {
    document.getElementById("login-container").hidden = true;
    document.getElementById("dashboard").hidden = false;
    document.getElementById("admin-bar").hidden = false;
}


// Admin Logout

function logout(message = "") {
    accessToken = null;
    sessionVersion++;

    clearTimeout(refreshTimer);

    refreshTimer = null;
    loadingSession = null;

    cachedDevices = [];
    registeringDevice = false;
    selectedDeviceId = null;
assigningExternalId = false;

document.getElementById("assign-id-form").reset();

document.getElementById("assign-id-container").hidden = true;

document.getElementById("assign-device-info").textContent = "";

document.getElementById("save-external-id-button").disabled = false;

document.getElementById("save-external-id-button").textContent =
    "Assign ID";

document.getElementById("cancel-assign-id-button").disabled = false;

    document.getElementById("dashboard").hidden = true;
    document.getElementById("admin-bar").hidden = true;
    document.getElementById("login-container").hidden = false;

    document.getElementById("admin-name").textContent = "";
    document.getElementById("login-form").reset();

    document.getElementById("device-form").reset();
    document.getElementById("device-form-container").hidden = true;
    document.getElementById("device-search").value = "";
    document.getElementById("device-status-filter").value = "All";

    document.getElementById("register-device-button").disabled = false;
    document.getElementById("register-device-button").textContent =
        "Register Device";

    document.getElementById("cancel-device-button").disabled = false;
    document.getElementById("add-device-button").disabled = false;

    showDeviceMessage("");

    const sections = {
        overview: "System Overview",
        metrics: "Communication Metrics",
        incidents: "Security Incidents"
    };

    Object.entries(sections).forEach(([id, title]) => {
        const heading = document.createElement("h2");
        heading.textContent = title;

        document.getElementById(id).replaceChildren(heading);
    });

    document.getElementById("devices").replaceChildren();

    const loginError = document.getElementById("login-error");

    loginError.textContent = message;
    loginError.hidden = !message;
}


// System Overview

function renderOverview(devices, incidents) {
    const totalDevices = devices.length;

    const normalDevices = devices.filter(
        d => d.security_status === "Normal"
    ).length;

    const alertDevices = devices.filter(
        d => d.security_status === "Alert"
    ).length;

    const quarantinedDevices = devices.filter(
        d => d.security_status === "Quarantined"
    ).length;

    const totalIncidents = incidents.length;

    const openIncidents = incidents.filter(
        i => i.incident_status === "Open"
    ).length;

    const containedIncidents = incidents.filter(
        i => i.incident_status === "Contained"
    ).length;

    const resolvedIncidents = incidents.filter(
        i => i.incident_status === "Resolved"
    ).length;

    const lastUpdate = new Date().toLocaleTimeString("en-GB");

    document.getElementById("overview").innerHTML = `
        <h2>System Overview</h2>

        <p class="normal">Connected to Backend</p>

        <div class="stats-grid">

            <div class="stat-card">
                <h3>Total Devices</h3>
                <span>${totalDevices}</span>
            </div>

            <div class="stat-card normal">
                <h3>Normal Devices</h3>
                <span>${normalDevices}</span>
            </div>

            <div class="stat-card alert">
                <h3>Alert Devices</h3>
                <span>${alertDevices}</span>
            </div>

            <div class="stat-card quarantined">
                <h3>Quarantined Devices</h3>
                <span>${quarantinedDevices}</span>
            </div>

            <div class="stat-card">
                <h3>Total Incidents</h3>
                <span>${totalIncidents}</span>
            </div>

            <div class="stat-card incident-open">
                <h3>Open Incidents</h3>
                <span>${openIncidents}</span>
            </div>

            <div class="stat-card incident-contained">
                <h3>Contained Incidents</h3>
                <span>${containedIncidents}</span>
            </div>

            <div class="stat-card incident-resolved">
                <h3>Resolved Incidents</h3>
                <span>${resolvedIncidents}</span>
            </div>

        </div>

        <p class="last-update">
            Last successful update: ${lastUpdate}
        </p>
    `;
}


// Device Messages

function showDeviceMessage(message, type = "") {
    const element = document.getElementById("device-message");

    element.textContent = message;
    element.className = type;
    element.hidden = !message;
}


// Open Device Registration Form

function openDeviceForm() {
    if (
        !accessToken ||
        registeringDevice ||
        assigningExternalId
    ) {
        return;
    }

    closeAssignIdForm();

    showDeviceMessage("");

    document.getElementById("device-form-container").hidden = false;

    document.getElementById("device-name").focus();
}


// Close Device Registration Form

function closeDeviceForm() {
    if (registeringDevice) {
        return;
    }

    document.getElementById("device-form").reset();
    document.getElementById("device-form-container").hidden = true;

    showDeviceMessage("");
}


// Register New Device

async function registerDevice(event) {
    event.preventDefault();

    if (!accessToken || registeringDevice) {
        return;
    }

    const currentSession = sessionVersion;

    const deviceName =
        document.getElementById("device-name").value.trim();

    const deviceType =
        document.getElementById("device-type").value.trim();

    const externalId =
        document.getElementById("external-device-id").value.trim();

    if (!deviceName || !deviceType || !externalId) {
        showDeviceMessage(
            "Please complete all device fields.",
            "high"
        );

        return;
    }

    const externalIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

    if (!externalIdPattern.test(externalId)) {
        showDeviceMessage(
            "Invalid external device ID.",
            "high"
        );

        return;
    }

    const registerButton =
        document.getElementById("register-device-button");

    const cancelButton =
        document.getElementById("cancel-device-button");

    const addButton =
        document.getElementById("add-device-button");

    registeringDevice = true;

    registerButton.disabled = true;
    cancelButton.disabled = true;
    addButton.disabled = true;

    registerButton.textContent = "Registering...";

    showDeviceMessage("");

    try {
        await fetchData("/devices", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                device_name: deviceName,
                device_type: deviceType,
                external_device_id: externalId
            })
        });

        if (!accessToken || currentSession !== sessionVersion) {
            return;
        }

        document.getElementById("device-form").reset();
        document.getElementById("device-form-container").hidden = true;

        document.getElementById("device-search").value = "";
        document.getElementById("device-status-filter").value = "All";

        showDeviceMessage(
            `Device ${deviceName} registered successfully.`,
            "normal"
        );

        loadDashboard();

    } catch (error) {
        if (!accessToken || currentSession !== sessionVersion) {
            return;
        }

        showDeviceMessage(error.message, "high");

    } finally {
        if (currentSession === sessionVersion) {
            registeringDevice = false;

            registerButton.disabled = false;
            cancelButton.disabled = false;
            addButton.disabled = false;

            registerButton.textContent = "Register Device";
        }
    }
}


// Open Assign External ID Form

function openAssignIdForm(device) {
    if (!accessToken || assigningExternalId || registeringDevice) {
        return;
    }

    if (device.external_device_id) {
        return;
    }

    closeDeviceForm();

    selectedDeviceId = device.device_id;

    document.getElementById("assign-id-form").reset();

    document.getElementById("assign-device-info").textContent =
        `${device.device_name} (Internal ID: ${device.device_id})`;

    document.getElementById("assign-id-container").hidden = false;

    showDeviceMessage("");

    document.getElementById("assign-external-id").focus();
}


// Close Assign External ID Form

function closeAssignIdForm() {
    if (assigningExternalId) {
        return;
    }

    selectedDeviceId = null;

    document.getElementById("assign-id-form").reset();
    document.getElementById("assign-device-info").textContent = "";
    document.getElementById("assign-id-container").hidden = true;

    showDeviceMessage("");
}


// Assign External Device ID

async function assignExternalId(event) {
    event.preventDefault();

    if (
        !accessToken ||
        assigningExternalId ||
        registeringDevice ||
        selectedDeviceId === null
    ) {
        return;
    }

    const currentSession = sessionVersion;
    const deviceId = selectedDeviceId;

    const externalId = document.getElementById("assign-external-id")
        .value.trim();

    const externalIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

    if (!externalIdPattern.test(externalId)) {
        showDeviceMessage(
            "Invalid external device ID.",
            "high"
        );

        return;
    }

    const saveButton =
        document.getElementById("save-external-id-button");

    const cancelButton =
        document.getElementById("cancel-assign-id-button");

    const addButton =
        document.getElementById("add-device-button");

    assigningExternalId = true;

    saveButton.disabled = true;
    cancelButton.disabled = true;
    addButton.disabled = true;

    saveButton.textContent = "Assigning...";

    showDeviceMessage("");

    try {
        await fetchData(`/devices/${deviceId}/external-id`, {
            method: "PATCH",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                external_device_id: externalId
            })
        });

        if (!accessToken || currentSession !== sessionVersion) {
            return;
        }

        assigningExternalId = false;

        closeAssignIdForm();

        document.getElementById("device-search").value = "";
        document.getElementById("device-status-filter").value = "All";

        showDeviceMessage(
            `External ID ${externalId} assigned successfully.`,
            "normal"
        );

        loadDashboard();

    } catch (error) {
        if (!accessToken || currentSession !== sessionVersion) {
            return;
        }

        showDeviceMessage(error.message, "high");

    } finally {
        if (currentSession === sessionVersion) {
            assigningExternalId = false;

            saveButton.disabled = false;
            cancelButton.disabled = false;
            addButton.disabled = false;

            saveButton.textContent = "Assign ID";
        }
    }
}

// Device Search and Filter

function getFilteredDevices() {
    const search = document.getElementById("device-search")
        .value.trim().toLowerCase();

    const status = document.getElementById("device-status-filter")
        .value;

    return cachedDevices.filter(device => {
        const name = device.device_name.toLowerCase();

        const externalId =
            (device.external_device_id || "").toLowerCase();

        const matchesSearch =
            name.includes(search) ||
            externalId.includes(search);

        const matchesStatus =
            status === "All" ||
            device.security_status === status;

        return matchesSearch && matchesStatus;
    });
}


// IoT Devices


function renderDevices(devices) {
    document.getElementById("devices").innerHTML = `
        <div class="table-wrapper">
            <table>
                <thead>
                    <tr>
                        <th>Internal ID</th>
                        <th>External ID</th>
                        <th>Device Name</th>
                        <th>Type</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody></tbody>
            </table>
        </div>
    `;

    const tbody = document.querySelector("#devices tbody");

    if (devices.length === 0) {
        const cell = tbody.insertRow().insertCell();

        cell.colSpan = 6;

        cell.textContent = cachedDevices.length === 0
            ? "No devices registered"
            : "No matching devices found";

        return;
    }

    devices.forEach(device => {
        const row = tbody.insertRow();

        row.insertCell().textContent = device.device_id;

        const externalIdCell = row.insertCell();

        externalIdCell.textContent =
            device.external_device_id || "Not assigned";

        if (!device.external_device_id) {
            externalIdCell.classList.add("unassigned-id");
        }

        row.insertCell().textContent = device.device_name;
        row.insertCell().textContent = device.device_type;

        const statusCell = row.insertCell();

        statusCell.textContent = device.security_status;

        statusCell.classList.add(
            device.security_status.toLowerCase()
        );

        const actionCell = row.insertCell();

        if (!device.external_device_id) {
            const assignButton = document.createElement("button");

            assignButton.type = "button";
            assignButton.textContent = "Assign ID";
            assignButton.className = "assign-id-button";

            assignButton.addEventListener("click", () => {
                openAssignIdForm(device);
            });

            actionCell.appendChild(assignButton);

        } else {
            actionCell.textContent = "—";
        }
    });
}


// Update Device Table

function updateDeviceTable() {
    if (!accessToken) {
        return;
    }

    renderDevices(getFilteredDevices());
}


// Security Incidents

function renderIncidents(incidents, devices) {
    document.getElementById("incidents").innerHTML = `
        <h2>Security Incidents</h2>

        <table>
            <thead>
                <tr>
                    <th>Device</th>
                    <th>Incident</th>
                    <th>Severity</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
    `;

    const tbody = document.querySelector("#incidents tbody");

    if (incidents.length === 0) {
        const cell = tbody.insertRow().insertCell();

        cell.colSpan = 4;
        cell.textContent = "No security incidents recorded";

        return;
    }

    incidents.forEach(incident => {
        const row = tbody.insertRow();

        const device = devices.find(
            d => d.device_id === incident.device_id
        );

        row.insertCell().textContent =
            device ? device.device_name : incident.device_id;

        row.insertCell().textContent =
            incident.summary || "No summary";

        const severity = row.insertCell();

        severity.textContent = incident.severity;
        severity.className = incident.severity.toLowerCase();

        row.insertCell().textContent = incident.incident_status;
    });
}


// Communication Metrics

async function loadMetrics(devices, currentSession) {
    const observations = await Promise.all(
        devices.map(device =>
            fetchData(`/devices/${device.device_id}/observations`)
        )
    );

    if (!accessToken || currentSession !== sessionVersion) {
        return;
    }

    const allObservations = observations.flat();

    const totalMessages = allObservations.reduce(
        (sum, item) => sum + item.message_count, 0
    );

    document.getElementById("metrics").innerHTML = `
        <h2>Communication Metrics</h2>

        <div class="stats-grid">

            <div class="stat-card">
                <h3>Total Recorded Messages</h3>
                <span>${totalMessages}</span>
            </div>

            <div class="stat-card">
                <h3>Total Observations</h3>
                <span>${allObservations.length}</span>
            </div>

            <div class="stat-card normal connection-card">
                <h3>API Connection Status</h3>
                <span>Connected</span>
            </div>

        </div>
    `;
}


// Load Dashboard

async function loadDashboard() {
    if (!accessToken) {
        return;
    }

    const currentSession = sessionVersion;

    if (loadingSession === currentSession) {
        return;
    }

    loadingSession = currentSession;

    clearTimeout(refreshTimer);
    refreshTimer = null;

    try {
        const [devices, incidents] = await Promise.all([
            fetchData("/devices"),
            fetchData("/incidents")
        ]);

        if (!accessToken || currentSession !== sessionVersion) {
            return;
        }

        cachedDevices = devices;

        renderOverview(devices, incidents);
        updateDeviceTable();
        renderIncidents(incidents, devices);

        await loadMetrics(devices, currentSession);

    } catch (error) {
        if (!accessToken || currentSession !== sessionVersion) {
            return;
        }

        console.error("Dashboard update failed:", error);

        cachedDevices = [];

        const sections = {
            overview: "System Overview",
            metrics: "Communication Metrics",
            incidents: "Security Incidents"
        };

        Object.entries(sections).forEach(([id, title]) => {
            document.getElementById(id).innerHTML = `
                <h2>${title}</h2>
                <p class="high">Unable to load data</p>
            `;
        });

        document.getElementById("devices").innerHTML =
            '<p class="high">Unable to load devices</p>';

    } finally {
        if (currentSession === sessionVersion) {
            loadingSession = null;

            if (accessToken) {
                refreshTimer = setTimeout(loadDashboard, 5000);
            }
        }
    }
}


// Event Listeners

document.getElementById("login-form")
    .addEventListener("submit", login);

document.getElementById("logout-button")
    .addEventListener("click", () => logout());

document.getElementById("add-device-button")
    .addEventListener("click", openDeviceForm);

document.getElementById("cancel-device-button")
    .addEventListener("click", closeDeviceForm);

document.getElementById("device-form")
    .addEventListener("submit", registerDevice);

document.getElementById("device-search")
    .addEventListener("input", updateDeviceTable);

document.getElementById("device-status-filter")
    .addEventListener("change", updateDeviceTable);

document.getElementById("assign-id-form")
    .addEventListener("submit", assignExternalId);

document.getElementById("cancel-assign-id-button")
    .addEventListener("click", closeAssignIdForm);
// Initial State

logout();
