#!/firmadyne/sh

BUSYBOX=/firmadyne/busybox
BINARY=`${BUSYBOX} cat /firmadyne/service`
# not basename: BINARY may have arguments. Without a name the loop below would
# start the service again and again.
BINARY_NAME=`${BUSYBOX} cat /firmadyne/service_name`

if (${FIRMAE_ETC}); then
  ${BUSYBOX} sleep 120
  $BINARY &

  while (true); do
      ${BUSYBOX} sleep 10
      if ( ! (${BUSYBOX} ps | ${BUSYBOX} grep -v grep | ${BUSYBOX} grep -sqi ${BINARY_NAME}) ); then
          $BINARY &
      fi
  done
fi
