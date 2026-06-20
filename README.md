# Local EDR Lab

This is a tiny defensive Endpoint Detection and Response prototype for Windows.

It has three parts:

- `server.ps1` receives endpoint events, stores them locally, and creates alerts.
- `agent.ps1` collects Windows process telemetry and sends it to the server.
- `static/` contains a browser dashboard for recent events and alerts.

Everything runs locally on your machine. No cloud account, package install, admin rights, or external network is required.

## Start It

Open two terminals in this folder.

Terminal 1:

```powershell
powershell -ExecutionPolicy Bypass -File .\server.ps1
```

Terminal 2:

```powershell
powershell -ExecutionPolicy Bypass -File .\agent.ps1
```

Then open:

```text
http://127.0.0.1:8765
```

## What It Detects

The first rule set is intentionally simple and explainable:

- PowerShell encoded commands
- Suspicious download tools such as `certutil`, `bitsadmin`, `curl`, and `wget`
- Script interpreters launched from temporary user folders
- Suspicious `regsvr32` or `rundll32` command lines

Events are stored as JSON Lines in the `data` folder.

## Next Good Steps

After this runs, the next useful features are:

- Add file and network telemetry
- Add allowlists for trusted internal tools
- Add severity scoring and analyst notes
- Package the agent as a Windows service
- Add authentication before running outside a local lab
