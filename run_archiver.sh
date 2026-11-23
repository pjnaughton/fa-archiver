#!/bin/bash

set -xe

SCRIPT_DIR=$(dirname "${BASH_SOURCE}")

BUILD_PATH=build/x86_64
FA_ARCHIVER=fa-archiver
TARGET_PATH=/scratch/${USER}/${FA_ARCHIVER}

cp "${SCRIPT_DIR}/${BUILD_PATH}/${FA_ARCHIVER}" "${TARGET_PATH}"

PERM_ETH_P_IP="cap_net_raw,cap_net_admin=eip"
PERM_MLOCK="cap_ipc_lock=+ep"
sudo setcap "${PERM_ETH_P_IP} ${PERM_MLOCK}" "${TARGET_PATH}"

# shellcheck disable=SC2068
${TARGET_PATH} $@

