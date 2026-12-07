#!/bin/sh
JAVA_OPTIONS="${JAVA_OPTIONS:-} -Dweblogic.Stdout=/u01/domains/prod_domain/stdout.log"
export JAVA_OPTIONS
if [ -f "${DOMAIN_HOME}/bin/setUserOverrides.sh" ]; then
  . "${DOMAIN_HOME}/bin/setUserOverrides.sh"
fi
