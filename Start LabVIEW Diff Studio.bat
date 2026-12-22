@echo off
start "" pythonw -c "import uvicorn; from pathlib import Path; import sys; sys.path.insert(0, r'%~dp0'); import server; uvicorn.run(server.app, host='127.0.0.1', port=8790, log_config=None, use_colors=False)"
timeout /t 2 >nul
start "" "http://127.0.0.1:8790"
