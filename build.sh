#!/bin/sh
# Build the virus image (pinned to amd64 so it also works on Apple Silicon)
docker build --platform linux/amd64 -t virus .