
.PHONY: build clean test help default



BIN_NAME=bwbackup

VERSION := $(shell grep "const Version " version/version.go | sed -E 's/.*"(.+)"$$/\1/')
GIT_COMMIT=$(shell git rev-parse HEAD)
GIT_DIRTY=$(shell test -n "`git status --porcelain`" && echo "+CHANGES" || true)
BUILD_DATE=$(shell date '+%Y-%m-%d-%H:%M:%S')
IMAGE_NAME := "slurdge/bwbackup"

default: test

help:
	@echo 'Management commands for bwbackup:'
	@echo
	@echo 'Usage:'
	@echo '    make build           Compile the project.'
	@echo '    make test            Run the tests.'
	@echo '    make get-deps        Download the Go modules, mostly used for CI.'
	@echo '    make clean           Clean the directory tree.'
	@echo

build:
	@echo "building ${BIN_NAME} ${VERSION}"
	go build -ldflags "-X github.com/slurdge/bwbackup/version.GitCommit=${GIT_COMMIT}${GIT_DIRTY} -X github.com/slurdge/bwbackup/version.BuildDate=${BUILD_DATE}" -o bin/${BIN_NAME}

get-deps:
	go mod download

clean:
	@test ! -e bin/${BIN_NAME} || rm bin/${BIN_NAME}

test:
	go test ./...

