# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""`python -m app` starts RouteSentry on http://127.0.0.1:8000."""
import os

import uvicorn

uvicorn.run("app.main:app", host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "8000")))
