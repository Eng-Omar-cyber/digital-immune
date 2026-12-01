
const devices = [
    { name: "Temperature Sensor", status: "Normal", risk: "Low" },
    { name: "Smart Camera", status: "Suspicious", risk: "High" },
    { name: "Smart Light", status: "Normal", risk: "Low" },
    { name: "Motion Sensor", status: "Quarantined", risk: "High" }
];


document.getElementById("overview").innerHTML += `
    <p>Demo Mode</p>

    <div class="stats-grid">

        <div class="stat-card">
            <h3>Total Devices</h3>
            <span>${devices.length}</span>
        </div>

        <div class="stat-card normal">
            <h3>Normal Devices</h3>
            <span>${devices.filter(d => d.status === "Normal").length}</span>
        </div>

        <div class="stat-card suspicious">
            <h3>Suspicious Devices</h3>
            <span>${devices.filter(d => d.status === "Suspicious").length}</span>
        </div>

        <div class="stat-card quarantined">
            <h3>Quarantined Devices</h3>
            <span>${devices.filter(d => d.status === "Quarantined").length}</span>
        </div>

    </div>
`;



document.getElementById("devices").innerHTML += `
    <table>
        <thead>
            <tr>
                <th>Device</th>
                <th>Status</th>
                <th>Risk</th>
            </tr>
        </thead>
        <tbody>
            ${devices.map(device => `
                <tr>
                    <td>${device.name}</td>
                    <td class="${device.status.toLowerCase()}">
                        ${device.status}
                    </td>
                    <td class="${device.risk.toLowerCase()}">
                        ${device.risk}
                    </td>
                </tr>
            `).join("")}
        </tbody>
    </table>
`;



document.getElementById("metrics").innerHTML += `
    <div class="stats-grid">

        <div class="stat-card">
            <h3>Messages per Minute</h3>
            <span>120</span>
        </div>

        <div class="stat-card">
            <h3>Average Packet Size</h3>
            <span>256</span>
            <p>Bytes</p>
        </div>

        <div class="stat-card normal connection-card">
            <h3>Connection Status</h3>
            <span>Active</span>
        </div>

    </div>
`;



document.getElementById("incidents").innerHTML += `
    <table>
        <thead>
            <tr>
                <th>Device</th>
                <th>Incident</th>
                <th>Severity</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td>Smart Camera</td>
                <td>Suspicious Activity</td>
                <td class="medium">Medium</td>
            </tr>
            <tr>
                <td>Motion Sensor</td>
                <td>Device Quarantined</td>
                <td class="high">High</td>
            </tr>
        </tbody>
    </table>
`;


console.log("Digital Immunity Dashboard is running");

