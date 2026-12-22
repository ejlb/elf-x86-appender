#!/bin/sh
# Shell into the container with the sources mounted at /virus
# inside: cd /virus/appender && make  (or /virus/stealth)
# then go to /tmp to run the virus
docker run --platform linux/amd64 -v $(pwd)/src:/virus -i -t virus /bin/bash