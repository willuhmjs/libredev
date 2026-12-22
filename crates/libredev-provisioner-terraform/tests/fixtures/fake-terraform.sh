#!/bin/sh
# Fake OpenTofu CLI used by the bridge tests. Marker files in the working
# directory select fixture output and failure behavior.
set -e

if [ -f .fake-argv-on ]; then
  {
    printf 'CWD %s\n' "$PWD"
    for a in "$@"; do printf 'ARG %s\n' "$a"; done
    printf -- '--\n'
  } >> .argv.log
fi

cmd="${1:-}"
if [ "$#" -gt 0 ]; then shift; fi

case "$cmd" in
version)
  script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  if [ "${1:-}" != "-json" ]; then
    if [ -f "$script_dir/version.banner" ]; then
      cat "$script_dir/version.banner"
    else
      printf '%s\n' 'OpenTofu v1.6.2' 'on darwin_arm64'
    fi
  elif [ -f "$script_dir/version.json" ]; then
    cat "$script_dir/version.json"
  else
    printf '%s\n' '{"terraform_version":"1.6.2","tofu_version":"1.6.2","platform":"fake"}'
  fi
  ;;
init)
  if [ -f hang.json ]; then
    started_file=$(cat hang.json)
    printf 'started\n' > "$started_file"
    trap 'printf "int\n" > "$started_file.int"; exit 130' INT
    i=0
    while [ "$i" -lt 300 ]; do
      sleep 0.1 || true
      i=$((i + 1))
    done
  fi
  mkdir -p .terraform/modules/example
  printf '%s\n' '{"Modules":[{"Key":"","Source":"registry.opentofu.org/libredev/example","Version":"1.0.0"}]}' > .terraform/modules/modules.json
  printf '%s\n' '# cached module' > .terraform/modules/example/main.tf
  printf '%s\n' '{"@level":"info","@message":"Initializing the backend..."}'
  ;;
plan)
  for a in "$@"; do
    case "$a" in
      -out=*) printf 'fake-plan-bytes' > "${a#-out=}" ;;
    esac
  done
  printf '%s\n' 'Planning...'
  if [ -f emit-env.json ]; then
    for a in "$@"; do printf 'ARG %s\n' "$a"; done
    env | sort
  fi
  if [ -f .fake-plan-exit ]; then
    exit "$(cat .fake-plan-exit)"
  fi
  ;;
show)
  case " $* " in
    *" tfplan "*|*" terraform.tfplan "*)
      if [ -f show.json ]; then cat show.json; else printf '{}\n'; fi
      ;;
    *)
      [ -f terraform.tfstate ]
      if [ -f state-show.json ]; then cat state-show.json; else printf '{}\n'; fi
      ;;
  esac
  ;;
apply)
  [ -f tfplan ] || [ -f terraform.tfplan ]
  printf '%s\n' 'Apply complete! Resources: 1 added, 0 changed, 0 destroyed.'
  if [ -f raw-state.json ]; then
    cp raw-state.json terraform.tfstate
  else
    printf '%s\n' '{"version":4,"resources":[]}' > terraform.tfstate
  fi
  ;;
graph)
  script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  {
    for a in "$@"; do printf 'ARG %s\n' "$a"; done
    printf -- '--\n'
  } >> "$script_dir/graph-argv.log"
  has_plan=false
  wants_plan_type=false
  for a in "$@"; do
    case "$a" in
      -plan=*)
        has_plan=true
        plan_file=${a#-plan=}
        if [ ! -f "$plan_file" ]; then
          printf '%s\n' "missing $plan_file" >&2
          exit 1
        fi
        ;;
      -type=plan)
        wants_plan_type=true
        ;;
    esac
  done
  if [ "$wants_plan_type" = true ] && [ "$has_plan" != true ]; then
    printf '%s\n' 'graph -type=plan requires -plan=terraform.tfplan' >&2
    exit 1
  fi
  if [ "$has_plan" != true ] && [ ! -f terraform.tfstate ]; then
    printf '%s\n' 'config graph requires terraform.tfstate' >&2
    exit 1
  fi
  if [ -f graph.json ]; then
    cat graph.json
  else
    printf '%s\n' 'digraph {' '"docker_container.dev" -> "libredev_agent.dev";' '}'
  fi
  ;;
noisy)
  i=0
  while [ "$i" -lt 30 ]; do
    printf 'tick\n'
    sleep 0.1
    i=$((i + 1))
  done
  ;;
hang)
  printf 'started\n' > .started
  trap 'printf "int\n" > .int' INT
  i=0
  while [ "$i" -lt 300 ]; do
    sleep 0.1 || true
    i=$((i + 1))
  done
  ;;
echo-args)
  for a in "$@"; do printf 'ARG %s\n' "$a"; done
  env | sort
  ;;
fail)
  printf 'failure hunter2\n' >&2
  exit 1
  ;;
*)
  ;;
esac
