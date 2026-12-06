.PHONY: dev test lint build

dev:
	.venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8011

test:
	.venv/bin/pytest -v

lint:
	.venv/bin/ruff check app tests

build:
	docker compose build
