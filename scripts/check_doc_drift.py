#!/usr/bin/env python3
"""Automated Doc x Code Drift checker (`EVO-C02`, `D1`-`D11`).

Verifies that canonical markdown docs and Helm metadata stay synchronized with
exact counts, filenames, routes, and workflow triggers in the codebase.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent


def read(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


errors: list[str] = []


def require_contains(rel_path: str, needle: str, label: str) -> None:
    text = read(rel_path)
    if needle not in text:
        errors.append(f"{rel_path}: missing {label!r} (expected {needle!r})")


def forbid_contains(rel_path: str, needle: str, label: str) -> None:
    text = read(rel_path)
    if needle in text:
        errors.append(f"{rel_path}: stale {label!r} still present ({needle!r})")


# 1. `D1`: Exact count of ES modules in web/js/
js_count = len(list((ROOT / "web/js").glob("*.js")))
for doc in ["README.md", "web/README.md", "docs/README.md", "docs/arquitetura.md"]:
    require_contains(doc, str(js_count), f"exact web/js/*.js count ({js_count})")
    forbid_contains(doc, "26 módulos", "stale 26 módulos count")
    forbid_contains(doc, "26 Módulos", "stale 26 Módulos count")

# 2. `D2`: Exact Service Worker CACHE_NAME
sw_text = read("web/sw.js")
m_sw = re.search(r'CACHE_NAME\s*=\s*"([^"]+)"', sw_text)
assert m_sw, "web/sw.js: CACHE_NAME not found"
cache_name = m_sw.group(1)
for doc in ["README.md", "web/README.md", "docs/arquitetura.md"]:
    require_contains(doc, cache_name, f"current SW CACHE_NAME ({cache_name})")
    forbid_contains(doc, "capiba-shell-v63", "stale capiba-shell-v63")

# 3. `D3` & `D4`: pages.yml trigger + infra-tofu.yml environment
pages_yml = read(".github/workflows/pages.yml")
assert "workflow_dispatch:" in pages_yml
require_contains("docs/operacao-e-deploy.md", "workflow_dispatch", "pages.yml manual trigger")
infra_yml = read(".github/workflows/infra-tofu.yml")
assert "inputs.environment" in infra_yml
require_contains("docs/operacao-e-deploy.md", "inputs.environment", "infra-tofu.yml environment")
forbid_contains("docs/operacao-e-deploy.md", "production-br", "stale environment production-br")

# 4. `D5`: Exact civic & identity SQL table counts
civic_tables = len(re.findall(r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+", read("sql/schema.sql"), re.I))
civic_pg_tables = len(re.findall(r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+", read("sql/schema_postgres.sql"), re.I))
assert civic_tables == civic_pg_tables, "SQLite vs Postgres civic table count mismatch"
id_tables = len(re.findall(r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+", read("sql/identity_schema.sql"), re.I))
for doc in ["README.md", "docs/arquitetura.md", "docs/guia-ponta-a-ponta.md", "docs/catalogo-de-dados.md"]:
    require_contains(doc, f"{civic_tables} tabelas", f"exact civic table count ({civic_tables})")
    require_contains(doc, f"{id_tables} tabelas", f"exact identity table count ({id_tables})")

# 5. `D6`: Exact capiba-api integration test suites
main_rs = read("crates/capiba-api/tests/integration/main.rs")
integration_mods = len(re.findall(r"^mod\s+\w+\s*;", main_rs, re.M))
total_suites = integration_mods + (1 if (ROOT / "crates/capiba-api/tests/postgres_infra_e2e.rs").exists() else 0)
for doc in ["README.md", "docs/referencia-api-e-cli.md"]:
    require_contains(doc, f"{total_suites} suítes", f"exact integration suites ({total_suites})")
    forbid_contains(doc, "17 suítes", "stale 17 suítes")
    forbid_contains(doc, "19 suítes", "stale 19 suítes")

# 6. `D7`: Critical routes & CLI leaf actions documented in docs/referencia-api-e-cli.md
args_rs = read("crates/capiba-etl/src/cli/args.rs")
leaf_actions = len(re.findall(r"Self::(?:Fiscal|Social|Geo)\(.+\)\s*=>\s*\d+", args_rs))
for route in ["/livez", "/readyz", "/reopen", "/retract", "/reopen-log"]:
    require_contains("docs/referencia-api-e-cli.md", route, f"API route {route}")
require_contains("docs/referencia-api-e-cli.md", f"{leaf_actions} ações leaf", f"CLI leaf actions ({leaf_actions})")

# 7. `D8` & `D9`: Zero legacy pre-refactoring filenames in canonical docs
legacy_patterns = [
    r"(?<![a-z_])bairro_match\.rs",
    r"(?<![a-z_])ibge_malhas_bairros\.rs",
    r"(?<![a-z_])mapas_culturais\.rs",
    r"(?<![a-z_])senado\.rs",
    r"(?<![a-z_])camara\.rs",
    r"(?<![a-z_])orchestrator\.rs",
    r"(?<![a-z_])routes/signals\.rs",
    r"(?<![a-z_/])harness\.rs",
    r"capiba-lakehouse/src/ports\.rs",
]
canonical_docs = [
    "README.md",
    "web/README.md",
    "docs/README.md",
    "docs/guia-ponta-a-ponta.md",
    "docs/arquitetura.md",
    "docs/arquitetura-lakehouse-estocologico.md",
    "docs/catalogo-de-dados.md",
    "docs/referencia-api-e-cli.md",
    "docs/operacao-e-deploy.md",
]
for doc in canonical_docs:
    text = read(doc)
    for pat in legacy_patterns:
        if re.search(pat, text):
            errors.append(f"{doc}: stale legacy filename matching {pat!r} still present")

# 8. `D10` & `D11`: 5.571 municipalities & Chart.yaml repository URL
require_contains("web/assets/hero/README.md", "5.571", "5.571 municípios")
forbid_contains("web/assets/hero/README.md", "5.570", "stale 5.570 cidades")
require_contains("deploy/helm/capiba/Chart.yaml", "0b3st4f3r4/capiba", "canonical GitHub org/repo")
forbid_contains("deploy/helm/capiba/Chart.yaml", "silvanoneto/capiba", "stale GitHub URL")

if errors:
    print("Doc x Code Drift errors detected:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"OK: Zero Doc x Code drift D1-D11 ({js_count} JS modules, {cache_name}, "
    f"{civic_tables} civic / {id_tables} identity tables, {total_suites} API suites, {leaf_actions} CLI leaf actions)"
)
