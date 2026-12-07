#!/bin/sh
# Tomcat setenv.sh
CATALINA_OPTS="${CATALINA_OPTS:-} -Xms1g -Xmx2g -XX:+HeapDumpOnOutOfMemoryError"
