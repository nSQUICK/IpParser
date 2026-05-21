FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY requirements-agent.txt /app/requirements-agent.txt
COPY agent /app/agent
COPY agent_vendor /app/agent_vendor
COPY server /app/server
COPY shared /app/shared

RUN mkdir -p /app/data

EXPOSE 25565

CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "25565"]
