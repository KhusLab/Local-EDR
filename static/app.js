const alertsEl = document.querySelector("#alerts");
const eventsEl = document.querySelector("#events");
const alertCountEl = document.querySelector("#alert-count");
const eventCountEl = document.querySelector("#event-count");
const updatedEl = document.querySelector("#updated");

function formatTime(value) {
  if (!value) return "";
  return new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function text(value) {
  return value === null || value === undefined || value === "" ? "Unknown" : String(value);
}

function renderAlerts(alerts) {
  alertCountEl.textContent = alerts.length;
  if (!alerts.length) {
    alertsEl.className = "list empty";
    alertsEl.textContent = "No alerts yet";
    return;
  }

  alertsEl.className = "list";
  alertsEl.innerHTML = alerts
    .map(
      (alert) => `
        <article class="alert ${alert.severity}">
          <div class="alert-title">
            <span>${text(alert.title)}</span>
            <span class="severity">${text(alert.severity)}</span>
          </div>
          <p>${text(alert.description)}</p>
          <div class="evidence">${text(alert.evidence)}</div>
        </article>
      `
    )
    .join("");
}

function renderEvents(events) {
  eventCountEl.textContent = events.length;
  eventsEl.innerHTML = events
    .map((event) => {
      const data = event.data || {};
      return `
        <tr>
          <td>${formatTime(event.observed_at)}</td>
          <td>${text(event.host)}</td>
          <td>${text(data.name)}<br><span class="evidence">PID ${text(data.pid)}</span></td>
          <td>${text(data.command_line || data.executable || data.name)}</td>
        </tr>
      `;
    })
    .join("");
}

async function refresh() {
  const [alertsResponse, eventsResponse] = await Promise.all([fetch("/api/alerts"), fetch("/api/events")]);
  const [{ alerts }, { events }] = await Promise.all([alertsResponse.json(), eventsResponse.json()]);
  renderAlerts(alerts);
  renderEvents(events);
  updatedEl.textContent = `Updated ${new Date().toLocaleTimeString()}`;
}

refresh().catch(() => {
  updatedEl.textContent = "Server reachable, waiting for data";
});
setInterval(refresh, 3000);

