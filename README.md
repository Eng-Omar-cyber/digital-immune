# Digital Immune

IoT cybersecurity graduation project.

## Current backend features

- Register and list devices.
- View a device by ID.
- Store communication observations.
- Calculate message rate.
- List observations for a device.
- Validate device inputs and observation time windows.

MQTT integration, detection, quarantine, and the dashboard
are still under development.

## Setup on Windows

Use Python 3.14 and run these commands from the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Create local database tables

```powershell
.\.venv\Scripts\python.exe -c "from database import Base, engine; import models; Base.metadata.create_all(engine)"
```

This creates missing tables. It does not migrate existing tables.

## Run the backend

```powershell
.\.venv\Scripts\python.exe -m uvicorn main:app --reload
```

API documentation: http://127.0.0.1:8000/docs

Press Ctrl+C to stop the server.

## SQLAlchemy troubleshooting

If Windows blocks SQLAlchemy compiled extensions, run:

```powershell
$env:DISABLE_SQLALCHEMY_CEXT = "1"
.\.venv\Scripts\python.exe -m pip install --force-reinstall --no-cache-dir --no-binary=sqlalchemy SQLAlchemy==2.1.9
```

## Local files

The virtual environment, local database, and secrets are excluded
from Git. Each team member creates their own environment and database.