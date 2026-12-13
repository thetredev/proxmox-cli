#!/bin/sh

set -xeu


panic_no_runtime () {
    echo "Neither Podman nor Docker have been found! Aborting..."
    exit 1
}


docker_bin=$(which /usr/bin/podman || which /usr/bin/docker || panic_no_runtime)
root_dir=$(git rev-parse --show-toplevel)

${docker_bin} build -t proxmox-cli-e2e ${root_dir}/docker

get_env_value () {
    grep -v '^#' ${root_dir}/.env | grep "^${1}=" | cut -d= -f2-
}

# the lab's CA bundle is a file of the host: it is mounted where the container expects it (PROXMOX_E2E_CA_BUNDLE)
ca_bundle=$(get_env_value 'PROXMOX_E2E_CA_BUNDLE')
case "${ca_bundle}" in
  "~/"*) ca_bundle="${HOME}/${ca_bundle#"~/"}" ;;
esac

# KVM is passed through only where the host has it (a runner without it fails on a missing device): without it the
# entrypoint runs the lab in software mode (--software, as the CI job says too)
kvm_options=""
if [ -e /dev/kvm ]; then
  kvm_options="--device /dev/kvm --group-add keep-groups"
fi

# /dev/null over /src/.env below: the tool lets a .env win over the -e values, and its key path does not exist here
${docker_bin} run --rm $kvm_options \
  -e UV_LINK_MODE=copy \
  -e UV_PROJECT_ENVIRONMENT=/opt/venv \
  -e PROXMOX_E2E_TOKEN_VALUE=$(get_env_value 'PROXMOX_E2E_TOKEN_VALUE') \
  -e PROXMOX_E2E_SSL_FINGERPRINT=$(get_env_value 'PROXMOX_E2E_SSL_FINGERPRINT') \
  -e PROXMOX_E2E_CA_BUNDLE=/run/pve-root-ca.pem \
  -e PROXMOX_E2E_SSH_PRIVKEY_BASE64=$(get_env_value 'PROXMOX_E2E_SSH_PRIVKEY_BASE64') \
  -e PROXMOX_E2E_IMAGE=$(get_env_value 'PROXMOX_E2E_IMAGE') \
  -e PROXMOX_E2E_USER=$(get_env_value 'PROXMOX_E2E_USER') \
  -e PROXMOX_E2E_TOKEN_NAME=$(get_env_value 'PROXMOX_E2E_TOKEN_NAME') \
  -e PROXMOX_E2E_TEMPLATE=$(get_env_value 'PROXMOX_E2E_TEMPLATE') \
  -e PROXMOX_E2E_STORAGE=$(get_env_value 'PROXMOX_E2E_STORAGE') \
  -v $(pwd):/src \
  -v /dev/null:/src/.env:ro \
  -v /var/lib/pve-lab:/var/lib/pve-lab:ro \
  -v ${ca_bundle}:/run/pve-root-ca.pem:ro \
  -it proxmox-cli-e2e ${@}
