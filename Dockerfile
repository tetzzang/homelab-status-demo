FROM python:3.13-slim
WORKDIR /app
COPY dashboard.py probes.py ./
COPY web/index.html web/app.js web/app.css ./web/
ENV DASHBOARD_CONTAINER=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65534:65534
ENTRYPOINT ["python", "dashboard.py"]
CMD ["--config","/config/checks.json","--bind","0.0.0.0","--allow-host","localhost"]
