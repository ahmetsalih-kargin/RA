#!/bin/bash
# FirmAE entry point. The pipeline lives in the Python package firmae/
# (firmae/pipeline.py); this wrapper keeps the old command line:
#
#   sudo ./run.sh [-r|-c|-a|-d|-b] <brand> <firmware|firmware_directory>
#
# Exit status: 0 = success; otherwise the code of the stage that failed
# (see firmae/errors.py). Before, the exit status was 0 whatever happened.
export FIRMAE_PROG="${0}"
FIRMAE_HOME="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || exit 1
# python3 -m looks for modules in the working directory first: a json.py next to a
# downloaded firmware must not run as root. Relative paths start at FIRMAE_HOME anyway.
cd -- "${FIRMAE_HOME}" || exit 1
export PYTHONPATH="${FIRMAE_HOME}${PYTHONPATH:+:${PYTHONPATH}}"
exec python3 -m firmae "$@"
