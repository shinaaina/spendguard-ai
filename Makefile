.PHONY: install seed test unit-test integration-test eval lint format demo terraform-validate clean

install:
	uv sync

seed:
	uv run python -m app.data.seed

test:
	uv run pytest -v

unit-test:
	uv run pytest tests/unit -v

integration-test:
	uv run pytest tests/integration -v

eval:
	uv run adk eval app tests/eval/spendguard_golden.evalset.json --config_file_path tests/eval/eval_config.json

lint:
	uv run ruff check .

format:
	uv run ruff format .

demo:
	uv run python -m app.demo_hitl

terraform-validate:
	cd terraform && terraform init -backend=false && terraform validate

clean:
	rm -f *.db *.db-shm *.db-wal
	rm -rf .pytest_cache .ruff_cache .adk __pycache__
