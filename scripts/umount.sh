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
    echo "Usage: umount.sh <image ID>"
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

echo "----Unmounting----"
if mountpoint -q "${IMAGE_DIR}"; then
    umount "${IMAGE_DIR}"
fi

echo "----Disconnecting Device File----"
# exactly the loop devices of this image (as in delete.sh)
for LOOP in `losetup -j "${IMAGE}" | cut -d: -f1`; do
    del_partition "${LOOP}"
done
