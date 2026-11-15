#Makefile reused from the previous IPK project - Network Scanner (2026)
CC = gcc
CFLAGS = -std=c17 -Wall -Wextra -Wpedantic -O2 -D_POSIX_C_SOURCE=200809L -pthread -Iinclude
LDFLAGS = -lcurl -pthread
SRC = $(wildcard src/*.c)
OBJ = $(SRC:.c=.o)
TARGET = isa-dnsproxy
LOGIN ?= xdrabbo00

SUBMISSION_FILES := \
	src \
	include \
	tests \
	Makefile \
	README.md \
	LICENSE \
	CHANGELOG.md

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean: 
	rm -f $(OBJ) $(TARGET) $(LOGIN).zip

test: $(TARGET)
	python3 tests/test_file.py --binary ./isa-dnsproxy

NixDevShellName:
	@echo c

pack:
	rm -f $(LOGIN).zip
	zip -r $(LOGIN).zip $(SUBMISSION_FILES) -x "src/*.o" "*.zip" ".git/*" ".DS_Store" "*/.DS_Store"
