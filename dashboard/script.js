
async function fetchData(endpoint) {
    const response = await fetch(endpoint, {
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error("HTTP Error: " + response.status);
    }

    return response.json();
}


// System Overview
function renderOverview(devices) {
    document.getElementById("overview").innerHTML = `
        <h2>System Overview</h2>
        <p class="normal">Connected to Backend</p>

        <div class="stats-grid">

            <div class="stat-card">
                <h3>Total Devices</h3>
                <span>${devices.length}</span>
            </div>

            <div class="stat-card normal">
                <h3>Normal Devices</h3>
                <span>${devices.filter(d => d.security_status === "Normal").length}</span>
            </div>

            <div class="stat-card alert">
                <h3>Alert Devices</h3>
                <span>${devices.filter(d => d.security_status === "Alert").length}</span>
            </div>

            <div class="stat-card quarantined">
                <h3>Quarantined Devices</h3>
                <span>${devices.filter(d => d.security_status === "Quarantined").length}</span>
            </div>

        </div>
    `;
}


// IoT Devices
function renderDevices(devices) {
    document.getElementById("devices").innerHTML = `
        <h2>IoT Devices</h2>

        <table>
            <thead>
                <tr>
                    <th>Device</th>
                    <th>Type</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
    `;

    const tbody = document.querySelector("#devices tbody");

    if (devices.length === 0) {
        const cell = tbody.insertRow().insertCell();
        cell.colSpan = 3;
        cell.textContent = "No devices registered";
        return;
    }

    devices.forEach(device => {
        const row = tbody.insertRow();

        row.insertCell().textContent = device.device_name;
        row.insertCell().textContent = device.device_type;

        const status = row.insertCell();
        status.textContent = device.security_status;
        status.className = device.security_status.toLowerCase();
    });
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
async function loadMetrics(devices) {
    const observations = await Promise.all(
        devices.map(device =>
            fetchData(`/devices/${device.device_id}/observations`)
        )
    );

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
    try {
        const [devices, incidents] = await Promise.all([
            fetchData("/devices"),
            fetchData("/incidents")
        ]);

        renderOverview(devices);
        renderDevices(devices);
        renderIncidents(incidents, devices);

        await loadMetrics(devices);

        console.log("Dashboard updated successfully");

    } catch (error) {
        console.error("Dashboard update failed:", error);

        const sections = {
            overview: "System Overview",
            devices: "IoT Devices",
            metrics: "Communication Metrics",
            incidents: "Security Incidents"
        };

        Object.entries(sections).forEach(([id, title]) => {
            document.getElementById(id).innerHTML = `
                <h2>${title}</h2>
                <p class="high">Unable to load data</p>
            `;
        });

    } finally {
        setTimeout(loadDashboard, 5000);
    }
}


// Start Dashboard
loadDashboard();
