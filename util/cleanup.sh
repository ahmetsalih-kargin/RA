#!/bin/bash
# Remove what FirmAE leaves behind -- and nothing else.
# The old version removed EVERY container on the host (`docker ps -a | xargs
# docker rm -f`) and detached EVERY loop device (`losetup -D`).

# containers started from the FirmAE core image (docker-helper.py runs "fcore")
docker ps -aq --filter ancestor=fcore | xargs -r docker rm -f

# mounts and loop devices of FirmAE images (scratch/<IID>/image.raw), on the
# host or created inside a container (/work/FirmAE/scratch/...)
# Deliberately not limited to one installation (unlike firmae.config's
# release_emulation and scripts/delete.sh): this is the manual "remove every
# FirmAE leftover on this host" tool -- like the fcore containers above -- and
# a container's paths (/work/FirmAE/...) are not this checkout's SCRATCH_DIR.
# It stops no processes.
# The paths come from the kernel: findmnt and losetup escape or split those with
# spaces or characters outside ASCII, which then match nothing.
MOUNTINFO=/proc/self/mountinfo
SYS_BLOCK=/sys/block
LC_ALL=C        # paths are bytes here, valid text or not

MNTS=()
mapfile -t MOUNTS < "${MOUNTINFO}"
for LINE in "${MOUNTS[@]}"; do
    read -r _ _ _ _ MNT _ <<< "${LINE}"
    # space, tab, newline and backslash are octal there (\040); printf wants \0040
    printf -v MNT %b "${MNT//\\/\\0}"
    [[ "${MNT}" =~ /scratch/[0-9]+/image$ ]] && MNTS+=("${MNT}")
done
for (( i=${#MNTS[@]}-1; i>=0; i-- )); do        # the latest mount first
    sudo umount "${MNTS[i]}"
done

IMAGE_RE='/scratch/[0-9]+/image\.raw( \(deleted\))?$'
for FILE in "${SYS_BLOCK}"/loop*/loop/backing_file; do
    IMAGE=$(cat "${FILE}" 2> /dev/null)
    [[ "${IMAGE}" =~ ${IMAGE_RE} ]] || continue
    LOOP=${FILE#"${SYS_BLOCK}"/}
    sudo losetup -d "/dev/${LOOP%%/*}"
done
