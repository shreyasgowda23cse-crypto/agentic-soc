docker compose up -d --build
docker compose exec ollama ollama pull gemma3:4b
docker compose exec app python -m backend.create_user analyst
Write-Host "Open http://127.0.0.1:8000"
