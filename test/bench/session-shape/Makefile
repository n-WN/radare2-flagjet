PYTHON ?= python3
CC ?= cc
FUNCTIONS ?= 512
STRINGS ?= 4096
SEED ?= 0x5e5510a7
BUILD := build
FIXTURE := $(BUILD)/fixture
SOURCE := $(BUILD)/fixture.c
UNAME_S := $(shell uname -s)
COMMON_CFLAGS := -O1 -g -fno-inline -fno-omit-frame-pointer -ffile-prefix-map=$(CURDIR)=.
ifeq ($(UNAME_S),Darwin)
REPRO_LDFLAGS := -Wl,-no_uuid
else
REPRO_LDFLAGS := -Wl,--build-id=none
endif

all: check $(FIXTURE)

check:
	$(PYTHON) check_sanitized.py

$(SOURCE): generate_fixture.py
	mkdir -p $(BUILD)
	$(PYTHON) generate_fixture.py --output $@ --functions $(FUNCTIONS) --strings $(STRINGS) --seed $(SEED)

$(FIXTURE): $(SOURCE)
	SOURCE_DATE_EPOCH=0 ZERO_AR_DATE=1 LC_ALL=C $(CC) $(COMMON_CFLAGS) $(CFLAGS) $< $(LDFLAGS) $(REPRO_LDFLAGS) -o $@

bench: $(FIXTURE)
	$(PYTHON) bench.py --fixture $(FIXTURE) --engine candidate=$${R2:-r2}

clean:
	rm -rf $(BUILD) results

.PHONY: all bench check clean
