#!/bin/sh
# Print disk usage for the current directory.
set -eu
echo "Disk usage:"
du -sh .
