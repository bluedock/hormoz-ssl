#!/bin/sh
# Health check for the Hormoz SSL API container.
set -e
exec wget -q -O /dev/null http://127.0.0.1:8080/api/health/live
