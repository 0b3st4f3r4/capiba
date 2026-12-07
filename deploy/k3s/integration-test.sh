#!/usr/bin/env bash
set -euo pipefail

# Testes de integração ponta-a-ponta do Umbrella Chart Capiba em Kubernetes/k3s.
# Uso:
#   ./deploy/k3s/integration-test.sh                 # Build, importa no k3s, instala chart, testa e limpa
#   ./deploy/k3s/integration-test.sh --skip-build    # Reutiliza imagem capiba:k3s-test já construída
#   ./deploy/k3s/integration-test.sh --skip-import   # Pula k3s ctr import (quando imagem já está no k3s)
#   ./deploy/k3s/integration-test.sh --keep          # Mantém namespace capiba-k3s-test após o teste
#   ./deploy/k3s/integration-test.sh --smoke-e2e     # Executa deploy/scripts/smoke-e2e.sh via port-forward

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHART_DIR="${ROOT_DIR}/deploy/helm/capiba"
VALUES_K3S="${CHART_DIR}/values-k3s.yaml"
IMAGE_REF="capiba:k3s-test"
RELEASE_NAME="capiba"
NAMESPACE="${CAPIBA_K3S_NAMESPACE:-capiba-k3s-test}"

SKIP_BUILD=false
SKIP_IMPORT=false
KEEP_NAMESPACE=false
RUN_SMOKE_E2E=false
PORT_FORWARD_PID=""

for arg in "$@"; do
  case "$arg" in
    --skip-build)
      SKIP_BUILD=true
      ;;
    --skip-import)
      SKIP_IMPORT=true
      ;;
    --keep)
      KEEP_NAMESPACE=true
      ;;
    --smoke-e2e)
      RUN_SMOKE_E2E=true
      ;;
    -h|--help)
      sed -n '3,9p' "$0"
      exit 0
      ;;
    *)
      echo "[k3s-test] Argumento desconhecido: $arg" >&2
      exit 2
      ;;
  esac
done

run_kubectl() {
  if command -v kubectl >/dev/null 2>&1; then
    kubectl "$@"
  elif command -v k3s >/dev/null 2>&1; then
    k3s kubectl "$@"
  else
    echo "[k3s-test] ERRO: nem 'kubectl' nem 'k3s kubectl' encontrado no PATH." >&2
    exit 1
  fi
}

cleanup() {
  if [[ -n "${PORT_FORWARD_PID:-}" ]]; then
    kill "${PORT_FORWARD_PID}" >/dev/null 2>&1 || true
  fi
  if [[ "$KEEP_NAMESPACE" == "false" ]]; then
    echo "[k3s-test] Limpando release e namespace '${NAMESPACE}'..."
    helm uninstall "$RELEASE_NAME" -n "$NAMESPACE" >/dev/null 2>&1 || true
    run_kubectl delete namespace "$NAMESPACE" --ignore-not-found=true >/dev/null 2>&1 || true
  else
    echo "[k3s-test] Namespace '${NAMESPACE}' mantido (--keep)."
  fi
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[k3s-test] ERRO: comando obrigatório '$1' não encontrado no PATH." >&2
    exit 1
  fi
}

require_cmd docker
require_cmd helm

if [[ -z "${KUBECONFIG:-}" ]]; then
  if [[ -r "${HOME}/.kube/config" ]]; then
    export KUBECONFIG="${HOME}/.kube/config"
  elif [[ -r /etc/rancher/k3s/k3s.yaml ]]; then
    export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
  elif [[ -e /etc/rancher/k3s/k3s.yaml ]]; then
    echo "[k3s-test] ERRO: '/etc/rancher/k3s/k3s.yaml' existe (0600 root:root), mas seu usuário não tem permissão de leitura e '~/.kube/config' não existe." >&2
    echo "[k3s-test] Execute uma das opções:" >&2
    echo "  Opção A (recomendada): mkdir -p ~/.kube && sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config && sudo chown \"\$(id -u):\$(id -g)\" ~/.kube/config && chmod 600 ~/.kube/config" >&2
    echo "  Opção B (execução direta): sudo ./deploy/k3s/integration-test.sh --skip-build" >&2
    exit 1
  fi
fi

if ! run_kubectl get nodes >/dev/null 2>&1; then
  echo "[k3s-test] ERRO: cluster Kubernetes/k3s inacessível ou serviço k3s inativo." >&2
  echo "[k3s-test] Ative o serviço k3s (ex.: sudo systemctl start k3s) e garanta acesso ao kubeconfig." >&2
  exit 1
fi

cd "$ROOT_DIR"

if [[ "$SKIP_BUILD" == "false" ]]; then
  echo "[k3s-test] Construindo imagem ${IMAGE_REF}..."
  docker build -t "$IMAGE_REF" .
else
  echo "[k3s-test] Pulando docker build (--skip-build); validando imagem local ${IMAGE_REF}..."
  docker image inspect "$IMAGE_REF" >/dev/null 2>&1 || {
    echo "[k3s-test] ERRO: imagem ${IMAGE_REF} não encontrada no Docker local." >&2
    exit 1
  }
fi

if [[ "$SKIP_IMPORT" == "false" ]]; then
  if command -v k3s >/dev/null 2>&1; then
    echo "[k3s-test] Importando ${IMAGE_REF} no containerd do k3s..."
    if [[ "$(id -u)" -eq 0 || -w /run/k3s/containerd/containerd.sock ]]; then
      docker save "$IMAGE_REF" | k3s ctr images import -
    else
      docker save "$IMAGE_REF" | sudo k3s ctr images import -
    fi
  elif command -v ctr >/dev/null 2>&1; then
    echo "[k3s-test] Tentando importar ${IMAGE_REF} via ctr (namespace k8s.io)..."
    docker save "$IMAGE_REF" | sudo ctr -n k8s.io images import - || {
      echo "[k3s-test] AVISO: falha ao importar via ctr; o cluster precisará acessar ${IMAGE_REF}." >&2
    }
  fi
else
  echo "[k3s-test] Pulando importação no containerd (--skip-import)."
fi

trap cleanup EXIT

echo "[k3s-test] Aguardando CoreDNS e local-path-provisioner prontos no k3s..."
run_kubectl wait --for=condition=Available deployment/coredns -n kube-system --timeout=90s >/dev/null 2>&1 || true

echo "[k3s-test] Atualizando dependências e validando Umbrella Chart..."
helm dependency update "$CHART_DIR"
helm lint "$CHART_DIR" -f "$VALUES_K3S"

if [[ -f "${ROOT_DIR}/.env" ]]; then
  echo "[k3s-test] Sincronizando Secret opcional 'capiba-dotenv' a partir do '.env' na raiz..."
  run_kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | run_kubectl apply -f - >/dev/null
  run_kubectl -n "$NAMESPACE" create secret generic capiba-dotenv \
    --from-file=.env="${ROOT_DIR}/.env" \
    --dry-run=client -o yaml | run_kubectl apply -f - >/dev/null
else
  echo "[k3s-test] Nenhum '.env' na raiz encontrado; seguindo sem Secret 'capiba-dotenv'."
fi

echo "[k3s-test] Instalando release '${RELEASE_NAME}' no namespace '${NAMESPACE}'..."
helm upgrade --install "$RELEASE_NAME" "$CHART_DIR" \
  -f "$VALUES_K3S" \
  --namespace "$NAMESPACE" \
  --create-namespace \
  --atomic \
  --cleanup-on-fail \
  --wait \
  --timeout 180s

echo "[k3s-test] Executando suite helm test (1ª rodada — pós-bootstrap PVC)..."
helm test "$RELEASE_NAME" -n "$NAMESPACE" --logs

echo "[k3s-test] Validando subchart capiba-backup (Job derivado do CronJob verify-ledger)..."
run_kubectl delete job verify-ledger-smoke -n "$NAMESPACE" --ignore-not-found=true >/dev/null 2>&1 || true
run_kubectl create job --from="cronjob/${RELEASE_NAME}-capiba-backup-verify-ledger" verify-ledger-smoke -n "$NAMESPACE"
run_kubectl wait --for=condition=complete job/verify-ledger-smoke -n "$NAMESPACE" --timeout=60s
run_kubectl logs job/verify-ledger-smoke -n "$NAMESPACE"

echo "[k3s-test] Testando persistência no PVC e shutdown WAL gracioso via rollout restart..."
run_kubectl rollout restart "deployment/${RELEASE_NAME}-capiba-api" -n "$NAMESPACE"
run_kubectl rollout status "deployment/${RELEASE_NAME}-capiba-api" -n "$NAMESPACE" --timeout=120s

echo "[k3s-test] Recursos ativos no namespace '${NAMESPACE}':"
run_kubectl get pods,svc,pvc,ingress,cronjob -n "$NAMESPACE"

echo "[k3s-test] Executando suite helm test (2ª rodada — pós-restart com PVC preservado)..."
helm test "$RELEASE_NAME" -n "$NAMESPACE" --logs

if [[ "$RUN_SMOKE_E2E" == "true" ]] && [[ -x "${ROOT_DIR}/deploy/scripts/smoke-e2e.sh" ]]; then
  echo "[k3s-test] Executando smoke-e2e.sh via port-forward..."
  run_kubectl port-forward -n "$NAMESPACE" "svc/${RELEASE_NAME}-capiba-api" 18080:80 >/dev/null 2>&1 &
  PORT_FORWARD_PID=$!
  sleep 2
  "${ROOT_DIR}/deploy/scripts/smoke-e2e.sh" "http://127.0.0.1:18080"
fi

echo "[k3s-test] SUCESSO: todos os testes de integração no k3s passaram!"
