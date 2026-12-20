
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system --gid 10001 socapp && \
    useradd --system --uid 10001 --gid socapp --no-create-home socapp

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=socapp:socapp . .

RUN mkdir -p /app/data/incidents && \
    chown -R socapp:socapp /app

USER socapp

EXPOSE 8000

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
