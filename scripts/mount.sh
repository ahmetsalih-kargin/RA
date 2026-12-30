#!/bin/bash

set -e
set -u

if [ -e ./firmae.config ]; then
    source ./firmae.config
elif [ -e ../firmae.config ]; then
    source ../firmae.config
else
    echo "Error: Could not find 'firmae.config'!"
    exit 1
fi

if check_number "${1-}"; then
    echo "Usage: mount.sh <image ID>"
    exit 1
fi
IID=${1}

if check_root; then
    echo "Error: This script requires root privileges!"
    exit 1
fi

echo "----Running----"
IMAGE=`get_fs ${IID}`
IMAGE_DIR=`get_fs_mount ${IID}`

# a second read-write mount through another loop device would damage the file system
if mountpoint -q "${IMAGE_DIR}"; then
    echo "Error: ${IMAGE_DIR} is already mounted!"
    exit 1
fi

echo "----Making image directory----"
if [ ! -e "${IMAGE_DIR}" ]
then
        mkdir "${IMAGE_DIR}"
fi

echo "----Adding Device File----"
DEVICE=`add_partition "${IMAGE}"`

echo "----Mounting----"
# (mount_partition: nodev,nosuid, the image holds untrusted files)
if ! mount_partition "${DEVICE}" "${IMAGE_DIR}"; then
    del_partition "${DEVICE%p1}"
    exit 1
fi
