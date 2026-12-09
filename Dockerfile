FROM python:3.14-slim-trixie

RUN python -m pip install "uv==0.11.32"

COPY . /app
WORKDIR /app

RUN uv sync --locked --no-dev --compile-bytecode

ENTRYPOINT ["uv", "run", "--no-sync", "gunicorn", "--config", "gunicorn.conf.py", "--threads", "4", "-w", "1", "--access-logfile", "-", "--bind", "0.0.0.0:80", "flask_app:app"]

EXPOSE 80
