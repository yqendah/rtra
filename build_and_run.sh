#!/bin/bash

# Build the Docker image
docker build -t risk-assessment .

# Run the Docker container
docker run -it -e DOCKER_CONTAINER=1 --rm risk-assessment
